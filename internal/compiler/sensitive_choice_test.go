// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"strings"
	"testing"
)

// v2.1.1 console choice per sensitive group: "refuse" (fail_closed true,
// fallback REJECT) starts the group with REJECT with no relaxed warning; "proxy"
// (fail_closed false, fallback PROXY) ends it in Proxies and warns
// sensitive_<key>_relaxed. The two groups are independent.
func TestSensitiveChoicePerGroup(t *testing.T) {
	d := fixtureDoc()
	d["sensitive"] = map[string]any{
		"ai":    map[string]any{"pools": []any{"ai"}, "fail_closed": true, "fallback": "REJECT"},
		"hq_ip": map[string]any{"pools": []any{"main"}, "fail_closed": false, "fallback": "PROXY"},
	}
	v := mustCompile(t, mustV4(t, d))
	text := string(v.text)
	ai := groupOf(newPlan(d).build(), gAI)
	if strings.Join(ai.proxies, ",") != "REJECT,"+poolGroupPrefix+"ai" {
		t.Fatalf("missing all-dead guard: %v", ai.proxies)
	}
	if groupOf(newPlan(d).build(), gHQ).proxies[0] != poolGroupPrefix+"main" {
		t.Fatal("proxy fallback must still start with its bound pool")
	}
	tail := func(group string) string {
		i := strings.Index(text, "- name: \""+group+"\"")
		if i < 0 {
			t.Fatalf("group %s missing", group)
		}
		b := text[i:]
		b = b[:strings.Index(b, "\n    url:")]
		lines := strings.Split(strings.TrimSpace(b), "\n")
		return strings.TrimSpace(lines[len(lines)-1])
	}
	if got := tail(gAI); got != `- "`+poolGroupPrefix+`ai"` {
		t.Fatalf("AI (refuse) ends with %s", got)
	}
	if got := tail(gHQ); got != `- "`+gProxies+`"` {
		t.Fatalf("HQ (proxy) ends with %s", got)
	}
	codes := map[string]bool{}
	for _, f := range v.Findings() {
		codes[f.Code] = true
	}
	if codes["sensitive_ai_relaxed"] || !codes["sensitive_hq_ip_relaxed"] {
		t.Fatalf("warnings: %v", codes)
	}
}
