// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"strings"
	"testing"
)

func TestSameExitCompaction(t *testing.T) {
	for _, tc := range []struct {
		parent, child, exit string
		keep, late          bool
	}{
		{"microsoft", "onedrive", "pool:main", false, false},
		{"google", "google-gemini", "pool:main", false, false},
		{"google", "youtube", "pool:main", false, false},
		{"disney", "hulu", "pool:main", false, false},
		{"google", "google-gemini", "AI", true, false},
		{"google", "google-gemini", "pool:main", true, true},
		{"microsoft", "openai", "pool:main", true, false},
	} {
		doc := fixtureDoc()
		routes := map[string]any{tc.parent: "pool:main", tc.child: tc.exit}
		doc["service_routes"] = routes
		if tc.late {
			doc["custom_rules"] = []any{map[string]any{"type": "DOMAIN-SUFFIX", "value": "gemini.google.com", "target": "DIRECT", "late": true}}
		}
		text := string(mustCompile(t, ruleSetMode(t, doc)).text)
		rev := strings.TrimSpace(serviceRevision)
		if strings.Contains(text, "@"+rev+"/geo/geosite/"+tc.parent+".mrs") == tc.keep || strings.Contains(text, "hn-"+rev+"-"+tc.parent+"_domain.mrs") == tc.keep {
			t.Errorf("snapshot mismatch %+v", tc)
		}
		if !strings.Contains(text, "RULE-SET,"+tc.parent+"_domain,") || strings.Contains(text, "RULE-SET,"+tc.child+"_domain,") != tc.keep || strings.Contains(text, "./rule_provider/"+tc.child+"_domain.mrs") != tc.keep || len(routes) != 2 {
			t.Errorf("unexpected dedup %+v", tc)
		}
	}
}

func TestNestedExceptionBarrier(t *testing.T) {
	doc := fixtureDoc()
	doc["service_routes"] = map[string]any{"github-copilot": "AI", "github": "HQ_IP", "microsoft": "AI"}
	text := string(mustCompile(t, ruleSetMode(t, doc)).text)
	if !strings.Contains(text, "RULE-SET,github-copilot_domain,"+gAI) {
		t.Fatal("lost more specific service across a different exit")
	}
}

func TestServiceDefaultsAfterRestore(t *testing.T) {
	for _, profile := range []string{"standard", "minimal", "no_adblock"} {
		for _, closed := range []bool{false, true} {
			doc := fixtureDoc()
			doc["general"].(map[string]any)["rule_profile"] = profile
			for _, id := range []string{"ai", "hq_ip"} {
				s := doc["sensitive"].(map[string]any)[id].(map[string]any)
				s["fail_closed"] = closed
				if closed {
					s["fallback"] = "REJECT"
				} else {
					s["fallback"] = "PROXY"
				}
			}
			compile := func() string { return string(mustCompile(t, mustV4(t, doc)).text) }
			before := compile()
			doc["service_routes"] = map[string]any{"openai": "pool:main", "telegram": "AI"}
			changed := compile()
			if !strings.Contains(changed, "RULE-SET,openai_domain,"+poolGroupPrefix+"main") || !strings.Contains(changed, "RULE-SET,telegram_ip,"+gAI+",no-resolve") {
				t.Fatalf("service overrides missing: %s", profile)
			}
			for _, name := range []string{gAI, gHQ} {
				block := func(text string) string {
					for _, g := range groupBlocks(t, text) {
						if strings.HasPrefix(g, q(name)) {
							return g
						}
					}
					t.Fatalf("missing %s", name)
					return ""
				}
				if block(before) != block(changed) {
					t.Fatalf("changed failover for %s", name)
				}
			}
			doc["service_routes"] = map[string]any{}
			if compile() != before {
				t.Fatalf("empty overrides changed %s", profile)
			}
			delete(doc, "service_routes")
			if compile() != before {
				t.Fatalf("restoring defaults changed %s", profile)
			}
		}
	}
}
