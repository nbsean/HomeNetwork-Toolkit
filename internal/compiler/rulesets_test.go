// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v1.6.0 PR C: custom rule sets compile to u-<id> rule providers whose URL
// comes from the vault; business-group targets map to the v4 groups.

const rsCanaryHost = "rules.canary.invalid"

func ruleSetDoc() map[string]any {
	d := fixtureDoc()
	d["rule_sets"] = []any{
		map[string]any{"id": "ai_non_ip", "behavior": "classical", "format": "text", "url_ref": "rs_ai", "interval_s": 43200},
		map[string]any{"id": "apple_cdn", "behavior": "domain", "format": "text", "url_ref": "rs_apple"},
	}
	d["custom_rules"] = []any{
		map[string]any{"type": "RULE-SET", "value": "ai_non_ip", "target": "AI"},
		map[string]any{"type": "RULE-SET", "value": "apple_cdn", "target": "DIRECT_FIRST"},
		map[string]any{"type": "DOMAIN-SUFFIX", "value": "cn.example", "target": "CHINA"},
		map[string]any{"type": "GEOSITE", "value": "netflix", "target": "NETFLIX"},
	}
	return d
}

func ruleSetMode(t *testing.T, d map[string]any) Mode {
	t.Helper()
	dir := t.TempDir()
	st := fixtureStore(t)
	for ref, path := range map[string]string{"rs_ai": "/ai.list", "rs_apple": "/apple.list"} {
		if err := st.Put(ref, vault.Cred{Type: vault.TypeURL, Value: "https://" + rsCanaryHost + path}, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	if err := vault.Save(dir, st); err != nil {
		t.Fatal(err)
	}
	res := intent.Validate(d, st)
	if len(res.Errors) > 0 {
		t.Fatalf("doc invalid: %v", res.Errors)
	}
	if err := intent.Save(dir, res.Doc, 1); err != nil {
		t.Fatal(err)
	}
	md := DetectMode(dir)
	if !md.V4() {
		t.Fatalf("mode %s %v", md.Kind, md.Errors)
	}
	return md
}

func TestCustomRuleSetsCompile(t *testing.T) {
	v := mustCompile(t, ruleSetMode(t, ruleSetDoc()))
	text := string(v.text)
	for _, want := range []string{
		`- "RULE-SET,u-ai_non_ip,🤖 AI专用"`,
		`- "RULE-SET,u-apple_cdn,直连优先"`,
		`- "DOMAIN-SUFFIX,cn.example,中国"`,
		`- "GEOSITE,netflix,Netflix"`,
		"  u-ai_non_ip:\n    type: http\n    behavior: classical\n    format: text\n    url: \"https://" + rsCanaryHost + "/ai.list\"\n    path: \"./rule_provider/u-ai_non_ip.txt\"\n    interval: 43200",
		"  u-apple_cdn:\n    type: http\n    behavior: domain\n    format: text\n",
		"interval: 86400",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in compiled text", want)
		}
	}
	// a custom domain set feeds the DNS policy like a built-in one: direct-first -> domestic
	if !strings.Contains(text, "rule-set:u-apple_cdn") {
		t.Fatal("custom domain rule set missing from nameserver-policy")
	}
	// a classical set never becomes a DNS key
	if strings.Contains(text, "rule-set:u-ai_non_ip") {
		t.Fatal("classical rule set must not be a DNS policy key")
	}
}

func TestCustomRuleSetsAbsentKeepsText(t *testing.T) {
	a := string(mustCompile(t, mustV4(t, fixtureDoc())).text)
	if strings.Contains(a, "u-") && strings.Contains(a, "rule_provider/u-") {
		t.Fatal("no custom provider expected")
	}
}
