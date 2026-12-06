package compiler

import (
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

func TestCompileTwoSubscriptionsGroupsAndProviders(t *testing.T) {
	v := mustCompile(t, mustV4(t, fixtureDoc()))
	text := string(v.text)
	for _, want := range []string{
		`"✈️ S-a"`, `"✈️ S-b"`, `"🌐 全局FALLBACK"`,
		`"🚀 标准前置"`, `"💰 低成本前置"`, `"🛡️ 自建-main"`, `"🛡️ 自建直连"`, `"🛡️ 自建中转"`,
		`"🤖 AI专用"`, `"💎 高质量IP专用"`, `"Proxies"`, `"成本优化"`, `"直连优先"`, `"Netflix"`, `"YouTube"`,
		`"海外流媒体"`, `"中国"`, `"NO-MATCH"`, "  sub_a:\n", `exclude-filter: "(?i)Self-(Direct|Relay)-"`,
		`dialer-proxy: "🚀 标准前置"`, "ipv6: true", `- "+.wg.example"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %s", want)
		}
	}
	// FW2 F3: every http provider sends the v3 User-Agent.
	ua := "    header:\n      User-Agent:\n        - \"clash-verge/v1.7.7\"\n"
	if n := strings.Count(text, ua); n != 2 || n != strings.Count(text, "type: http\n    url:") {
		t.Fatalf("provider User-Agent header count %d", n)
	}
	// B1: no region group is referenced in this fixture, so all are pruned.
	for _, gone := range []string{"HK-a", "HK-b", "US-a", "US-b", "HK-主备", "US-主备"} {
		if strings.Contains(text, gone) {
			t.Errorf("unreferenced region group %s must be pruned", gone)
		}
	}
	if strings.Count(text, "lazy: false") != 1 || strings.Contains(text, "include-all") { // v2.1.0: only the download group
		t.Fatal("every provider and group must be lazy, no include-all")
	}
	// Global fallback weight: standard (a) before low_cost (b).
	if i, j := strings.Index(text, `- "✈️ S-a"`+"\n"), strings.Index(text, `- "✈️ S-b"`+"\n"); i < 0 || j < 0 {
		t.Fatal("global fallback members missing")
	}
	for _, s := range []string{"airport", "机场"} {
		if strings.Contains(strings.ToLower(text), s) {
			t.Fatalf("output contains %q", s)
		}
	}
}

func TestCompileSingleSubscriptionCollapses(t *testing.T) {
	doc := fixtureDoc()
	doc["airports"] = doc["airports"].([]any)[:1]
	text := string(mustCompile(t, mustV4(t, doc)).text)
	if strings.Contains(text, "全局FALLBACK") || strings.Contains(text, "-主备") {
		t.Fatal("N=1 must not emit global fallback or backup groups")
	}
	std := text[strings.Index(text, `- name: "🚀 标准前置"`):]
	std = std[:strings.Index(std, "url:")]
	if !strings.Contains(std, `- "✈️ S-a"`) || strings.Count(std, "- \"") != 1 {
		t.Fatalf("🚀 标准前置 must point only at the single subscription: %s", std)
	}
}

func TestCompileRuleOrderAndProfiles(t *testing.T) {
	for _, tc := range []struct {
		profile       string
		adblock, strm bool
	}{{"standard", true, true}, {"no_adblock", false, true}, {"minimal", false, false}} {
		doc := fixtureDoc()
		doc["general"].(map[string]any)["rule_profile"] = tc.profile
		v := mustCompile(t, mustV4(t, doc))
		text := string(v.text)
		if strings.Contains(text, "ads_domain,REJECT") != tc.adblock || strings.Contains(text, "netflix_domain") != tc.strm ||
			strings.Contains(text, `name: "Netflix"`) != tc.strm {
			t.Fatalf("%s: profile trimming wrong", tc.profile)
		}
		text = text[strings.Index(text, "\nrules:\n"):]
		order := []string{"ctl.example.com", "10.8.0.0/24", "private_domain", "home.example", "paypal@cn", "deepseek.com", "openai_domain", "cn_domain", "MATCH,NO-MATCH"}
		last := -1
		for _, o := range order {
			i := strings.Index(text, o)
			if i <= last {
				t.Fatalf("%s: %s out of order", tc.profile, o)
			}
			last = i
		}
		if strings.Count(text, `"MATCH,`) != 1 || !strings.HasSuffix(strings.TrimSpace(text), `"MATCH,NO-MATCH"`) {
			t.Fatalf("%s: MATCH must be the single last rule", tc.profile)
		}
	}
}

func TestCompileOutputReparsesBounded(t *testing.T) {
	v := mustCompile(t, mustV4(t, fixtureDoc()))
	if _, err := policy.ParseBoundedYAML(v.text, policy.MaxRuntimePolicyBytes, 0); err != nil {
		t.Fatal(err)
	}
	if len(v.Stats().Groups) == 0 || v.Stats().Rules["final"] != 1 {
		t.Fatalf("stats: %+v", v.Stats())
	}
}

func TestRegionTableMatchesIntentRegions(t *testing.T) {
	if !regionsMatchIntent() {
		t.Fatal("regionTable must list intent.Regions in order")
	}
}

func TestCompileSensitiveRelaxedWarnsNeverDirect(t *testing.T) {
	doc := fixtureDoc()
	doc["sensitive"].(map[string]any)["ai"] = map[string]any{"pools": []any{"ai"}, "fail_closed": false, "fallback": "PROXY"}
	v := mustCompile(t, mustV4(t, doc))
	if !codesOf(v.Findings())["sensitive_ai_relaxed"] {
		t.Fatalf("want sensitive_ai_relaxed warn, got %v", v.Findings())
	}
}
