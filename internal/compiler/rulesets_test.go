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

// v2.1.0: an inline (public) rule set URL is emitted as is; disabled custom
// rules are not emitted; late ones land after the built-in domestic tiers
// (C3-C6) and before C9; PROCESS-NAME with find_process_mode off is a warning.
func TestRuleSetInlineLateDisabled(t *testing.T) {
	d := ruleSetDoc()
	item := func(k string, i int) map[string]any { return d[k].([]any)[i].(map[string]any) }
	delete(item("rule_sets", 1), "url_ref")
	item("rule_sets", 1)["url"] = "https://" + rsCanaryHost + "/inline/apple.list"
	item("custom_rules", 1)["late"] = true
	item("custom_rules", 2)["disabled"] = true
	d["custom_rules"] = append(d["custom_rules"].([]any), map[string]any{"type": "PROCESS-NAME", "value": "agent-x", "target": "DIRECT"})
	d["general"].(map[string]any)["find_process_mode"] = "off"
	v := mustCompile(t, ruleSetMode(t, d))
	text := string(v.text)
	if !strings.Contains(text, `url: "https://`+rsCanaryHost+`/inline/apple.list"`) {
		t.Fatal("inline url not emitted")
	}
	if strings.Contains(text, "cn.example") {
		t.Fatal("disabled rule emitted")
	}
	late, cn, bili := strings.Index(text, "RULE-SET,u-apple_cdn,"), strings.Index(text, "RULE-SET,cn_domain,"), strings.Index(text, "RULE-SET,bilibili_domain,")
	if late < 0 || !(bili < late && late < cn) {
		t.Fatalf("late rule position: late=%d bilibili=%d cn=%d", late, bili, cn)
	}
	warn := false
	for _, f := range v.Findings() {
		warn = warn || f.Code == "process_mode_off" && f.Severity == sevWarn
	}
	if !warn {
		t.Fatalf("process_mode_off warning missing: %v", v.Findings())
	}
}

func TestServiceExceptionsBeforeFamilies(t *testing.T) {
	doc := fixtureDoc()
	doc["service_routes"] = map[string]any{
		"apple-music": "AI", "onedrive": "HQ_IP", "microsoft": "AI",
		"disney": "AI", "hulu": "HQ_IP", "alphabet": "AI", "google-gemini": "HQ_IP",
		"google": "pool:main", "youtube": "HQ_IP",
	}
	text := string(mustCompile(t, ruleSetMode(t, doc)).text)
	m := reread(t, text)
	for _, pair := range [][2]string{{"onedrive", "microsoft"}, {"hulu", "disney"}, {"google-gemini", "google"}, {"youtube", "google"}, {"google", "alphabet"}} {
		first, second := pair[0]+"_domain", pair[1]+"_domain"
		i, j := strings.Index(text, "RULE-SET,"+first+","), strings.Index(text, "RULE-SET,"+second+",")
		if i < 0 || i >= j {
			t.Errorf("route order for %v", pair)
		}
		pos := map[string]int{}
		for n, policy := range m.dns.policy {
			for _, id := range strings.Split(strings.TrimPrefix(policy.key, "rule-set:"), ",") {
				pos[id] = n + 1
			}
		}
		if pos[first] == 0 || pos[first] >= pos[second] {
			t.Errorf("DNS order for %v", pair)
		}
	}
}

func TestBuiltinServiceExitAndDNS(t *testing.T) {
	for _, service := range []string{"telegram", "openai", "anthropic", "youtube", "netflix", "bilibili", "paypal", "apple-music", "google-gemini", "onedrive", "steam", "cursor"} {
		t.Run(service, func(t *testing.T) {
			doc := fixtureDoc()
			doc["service_routes"] = map[string]any{service: "pool:main"}
			text := string(mustCompile(t, ruleSetMode(t, doc)).text)
			group := poolGroupPrefix + "main"
			if !strings.Contains(text, "RULE-SET,"+service+"_domain,"+group) ||
				!strings.Contains(text, q("rule-set:"+service+"_domain")+":\n      - "+q(dnsRemote[0]+"#"+group)) {
				t.Fatal("service domain route or DNS did not follow the pool")
			}
			if service == "telegram" && !strings.Contains(text, "RULE-SET,telegram_ip,"+group+",no-resolve") {
				t.Fatal("missing Telegram IP route")
			}
		})
	}
}
