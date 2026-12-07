// SPDX-License-Identifier: GPL-3.0-or-later

package intent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v1.6.0 PR C: custom rule sets (rule_sets[] + RULE-SET custom rules) and
// the business-group rule targets.

var rsRefs = fakeRefs{"sub_a": vault.TypeURL, "sub_b": vault.TypeURL, "node_a": vault.TypeNode, "node_b": vault.TypeNode,
	"cert": vault.TypePEMPair, "ep": vault.TypeEndpoint, "panel": vault.TypeURL, "pat": vault.TypeToken,
	"pd": vault.TypeDomainList, "cred1": vault.TypeInboundCred, "rs_ai": vault.TypeURL, "rs_lan": vault.TypeURL}

func rsMutate(t *testing.T, fn func(m map[string]any)) Result {
	t.Helper()
	m := decode(t, fullDoc()).(map[string]any)
	sec(m, "general")["rule_profile"] = "standard"
	m["rule_sets"] = []any{
		map[string]any{"id": "ai_non_ip", "behavior": "classical", "format": "text", "url_ref": "rs_ai", "interval_s": 43200, "label": "AI"},
		map[string]any{"id": "lan_ip", "behavior": "classical", "format": "text", "url_ref": "rs_lan"},
	}
	m["custom_rules"] = []any{
		map[string]any{"type": "RULE-SET", "value": "ai_non_ip", "target": "AI"},
		map[string]any{"type": "RULE-SET", "value": "lan_ip", "target": "DIRECT", "no_resolve": true},
		map[string]any{"type": "DOMAIN-SUFFIX", "value": "example.invalid", "target": "CHINA"},
		map[string]any{"type": "GEOSITE", "value": "netflix", "target": "NETFLIX"},
	}
	fn(m)
	return Validate(m, rsRefs)
}

func TestRuleSetsValidAndStored(t *testing.T) {
	r := rsMutate(t, func(map[string]any) {})
	if len(r.Errors) != 0 {
		t.Fatalf("valid rule sets refused: %v", r.Errors)
	}
	rs, _ := r.Doc["rule_sets"].([]any)
	if len(rs) != 2 || item(r.Doc, "rule_sets", 1)["interval_s"] != nil {
		t.Fatalf("stored rule_sets = %v", rs)
	}
	for _, tg := range []string{"DIRECT_FIRST", "CHINA", "AI", "HQ_IP", "STREAM", "NETFLIX", "YOUTUBE"} {
		r := rsMutate(t, func(m map[string]any) { item(m, "custom_rules", 2)["target"] = tg })
		if len(r.Errors) != 0 {
			t.Fatalf("target %s refused: %v", tg, r.Errors)
		}
	}
}

func TestRuleSetsRejected(t *testing.T) {
	cases := []struct {
		name, path, code string
		fn               func(m map[string]any)
	}{
		{"bad id", "rule_sets[0].id", vault.CodePattern, func(m map[string]any) { item(m, "rule_sets", 0)["id"] = "AI-set" }},
		{"dup id", "rule_sets[1].id", vault.CodeDuplicate, func(m map[string]any) { item(m, "rule_sets", 1)["id"] = "ai_non_ip" }},
		{"behavior", "rule_sets[0].behavior", vault.CodeEnum, func(m map[string]any) { item(m, "rule_sets", 0)["behavior"] = "mixed" }},
		{"format", "rule_sets[0].format", vault.CodeEnum, func(m map[string]any) { item(m, "rule_sets", 0)["format"] = "json" }},
		{"ref type", "rule_sets[0].url_ref", vault.CodeRefType, func(m map[string]any) { item(m, "rule_sets", 0)["url_ref"] = "node_a" }},
		{"ref missing", "rule_sets[0].url_ref", vault.CodeRefMissing, func(m map[string]any) { item(m, "rule_sets", 0)["url_ref"] = "nope" }},
		{"interval", "rule_sets[0].interval_s", vault.CodeRange, func(m map[string]any) { item(m, "rule_sets", 0)["interval_s"] = 60 }},
		{"unknown set", "custom_rules[0].value", vault.CodeRefMissing, func(m map[string]any) { item(m, "custom_rules", 0)["value"] = "nope" }},
		{"unknown target", "custom_rules[2].target", vault.CodeEnum, func(m map[string]any) { item(m, "custom_rules", 2)["target"] = "STREAMING" }},
		{"minimal stream", "custom_rules[3].target", vault.CodeConflict, func(m map[string]any) { sec(m, "general")["rule_profile"] = "minimal" }},
	}
	for _, c := range cases {
		r := rsMutate(t, c.fn)
		if !hasErr(r, c.path, c.code) {
			t.Fatalf("%s: want %s/%s, got %v", c.name, c.path, c.code, r.Errors)
		}
	}
}

func TestRuleSetsAbsentKeepsDocumentByteIdentical(t *testing.T) {
	r := Validate(decode(t, fullDoc()), refs)
	b, _ := json.Marshal(r.Doc)
	if strings.Contains(string(b), "rule_sets") {
		t.Fatal("absent rule_sets must not be stored")
	}
}

func TestEnumsCarryRuleSetValues(t *testing.T) {
	var e map[string][]string
	if err := json.Unmarshal(Enums(), &e); err != nil {
		t.Fatal(err)
	}
	if got := e["rule_types"]; got[len(got)-1] != "RULE-SET" {
		t.Fatalf("rule_types = %v", got)
	}
	tg := strings.Join(e["rule_targets"], ",")
	if !strings.HasPrefix(tg, "DIRECT,REJECT,PROXY,LOW_COST,pool:<id>,") || !strings.HasSuffix(tg, "DIRECT_FIRST,CHINA,AI,HQ_IP,STREAM,NETFLIX,YOUTUBE") {
		t.Fatalf("rule_targets = %v", tg)
	}
	if strings.Join(e["rule_set_behaviors"], ",") != "domain,ipcidr,classical" || strings.Join(e["rule_set_formats"], ",") != "text,yaml,mrs" {
		t.Fatalf("rule set enums = %v %v", e["rule_set_behaviors"], e["rule_set_formats"])
	}
}

// v2.1.0: a rule set carries exactly one of url (public, inline) and url_ref
// (vault); an inline URL must be public; custom rules accept disabled / late;
// PROCESS-NAME with find_process_mode off is accepted (the compiler warns).
func TestRuleSetInlineURL(t *testing.T) {
	base := func(m map[string]any) {
		m["rule_sets"] = []any{map[string]any{"id": "ai_non_ip", "behavior": "classical", "format": "text", "url": "https://rules.example.invalid/List/non_ip/ai.conf"}}
		m["custom_rules"] = []any{map[string]any{"type": "RULE-SET", "value": "ai_non_ip", "target": "AI", "late": true},
			map[string]any{"type": "PROCESS-NAME", "value": "agent-x", "target": "DIRECT", "disabled": true}}
		sec(m, "general")["find_process_mode"] = "off"
	}
	r := rsMutate(t, base)
	if len(r.Errors) != 0 || item(r.Doc, "rule_sets", 0)["url"] != "https://rules.example.invalid/List/non_ip/ai.conf" {
		t.Fatalf("inline url: %v %v", r.Errors, r.Doc["rule_sets"])
	}
	if c := item(r.Doc, "custom_rules", 0); c["late"] != true || item(r.Doc, "custom_rules", 1)["disabled"] != true {
		t.Fatalf("late / disabled not stored: %v", r.Doc["custom_rules"])
	}
	for _, c := range []struct {
		name, path, code string
		fn               func(m map[string]any)
	}{
		{"both", "rule_sets[0].url", vault.CodeConflict, func(m map[string]any) { item(m, "rule_sets", 0)["url_ref"] = "rs_ai" }},
		{"neither", "rule_sets[0].url", vault.CodeRequired, func(m map[string]any) { delete(item(m, "rule_sets", 0), "url") }},
		{"http", "rule_sets[0].url", vault.CodePattern, func(m map[string]any) { item(m, "rule_sets", 0)["url"] = "http://rules.example.invalid/a.list" }},
		{"token", "rule_sets[0].url", vault.CodeSensitive, func(m map[string]any) {
			item(m, "rule_sets", 0)["url"] = "https://rules.example.invalid/a.list?token=abc"
		}},
		{"opaque", "rule_sets[0].url", vault.CodeSensitive, func(m map[string]any) {
			item(m, "rule_sets", 0)["url"] = "https://rules.example.invalid/s/0123456789abcdef0123456789abcdef/a.list"
		}},
		{"type", "rule_sets[0].url", vault.CodeType, func(m map[string]any) { item(m, "rule_sets", 0)["url"] = 7 }},
		{"late type", "custom_rules[0].late", vault.CodeType, func(m map[string]any) { item(m, "custom_rules", 0)["late"] = "yes" }},
	} {
		r := rsMutate(t, func(m map[string]any) { base(m); c.fn(m) })
		if !hasErr(r, c.path, c.code) {
			t.Errorf("%s: want %s/%s, got %v", c.name, c.path, c.code, r.Errors)
		}
	}
	for _, u := range []string{"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs",
		"https://cdn.example.invalid/gh/owner/repo@release/list.txt"} {
		if !PublicRuleSetURL(u) {
			t.Errorf("public refused: %s", u)
		}
	}
	for _, u := range []string{"https://a.example.invalid/api/v1/client/subscribe?token=x", "https://a.example.invalid/link/abc?clash=1",
		"https://a.example.invalid/sub/abcdef", "https://a.example.invalid/x?key=1"} {
		if PublicRuleSetURL(u) {
			t.Errorf("private accepted: %s", u)
		}
	}
}
