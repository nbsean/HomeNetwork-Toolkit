// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

func businessDoc() map[string]any {
	d := fixtureDoc()
	g := asMap(d["general"])
	g["layered_rules"] = true
	g["business_rules"] = true
	g["low_cost_pool"] = "ai"
	asMap(asList(d["self_pools"])[1])["front"] = "low_cost"
	d["service_routes"] = map[string]any{"google": "HQ_IP", "telegram": "HQ_IP", "apple": "LOW_COST", "microsoft": "LOW_COST", "google-gemini": "AI", "github-copilot": "AI", "viu": "MEDIA_HK", "abema": "MEDIA_JP", "bahamut": "MEDIA_TW"}
	return d
}

func TestBusinessRouting(t *testing.T) {
	d := businessDoc()
	asMap(d["general"])["sukka_reject"] = true
	d["custom_rules"] = []any{
		map[string]any{"type": "DOMAIN", "value": "deny.example.com", "target": "REJECT", "late": true},
		map[string]any{"type": "DOMAIN", "value": "force.example.com", "target": "DIRECT", "priority": "force"},
		map[string]any{"type": "DOMAIN", "value": "file.example.com", "target": "LOW_COST"},
		map[string]any{"type": "DOMAIN", "value": "late.example.com", "target": "REJECT", "priority": "extra"},
	}
	m := reparseText(t, dnsText(t, d))
	check := func(want ...string) {
		i := -1
		for _, text := range want {
			j := slices.Index(m.rules, text)
			if j <= i {
				t.Fatalf("rule %q at %d after %d", text, j, i)
			}
			i = j
		}
	}
	check("DOMAIN,force.example.com,DIRECT", "RULE-SET,ads_domain,REJECT", "DOMAIN-SUFFIX,douyin.com,DIRECT", "RULE-SET,google_domain,"+gHQ, "DOMAIN,file.example.com,"+gCost, "DOMAIN,deny.example.com,REJECT", "DOMAIN,late.example.com,REJECT")
	check("RULE-SET,sk_reject,REJECT", "RULE-SET,google-gemini_domain,"+gAI, "RULE-SET,sk_download,"+gCost, "RULE-SET,google_domain,"+gHQ)
	check("RULE-SET,github-copilot_domain,"+gAI, "RULE-SET,sk_download,"+gCost, "RULE-SET,github_domain,"+gProxies)
	check("RULE-SET,telegram_domain,"+gHQ, "RULE-SET,telegram_ip,"+gHQ+",no-resolve")
	check("RULE-SET,apple-cn_domain,"+gDirect1st, "RULE-SET,apple-update_domain,"+gCost, "RULE-SET,apple_domain,"+gCost)
	check("RULE-SET,win-update_domain,"+gCost, "RULE-SET,microsoft_domain,"+gCost)
	for _, r := range []string{"JP", "HK", "TW"} {
		name := customTargets["MEDIA_"+r]
		if i, ok := m.gidx[name]; !ok || m.groups[i].proxies[1] != gStream {
			t.Fatal(name)
		}
	}

	for key, target := range map[string]string{"sk_download": gCost, "sk_download_extra": gCost, "google-gemini_domain": gAI, "sk_microsoft": "DIRECT", "sk_apple": "DIRECT", "steam_cn": "DIRECT"} {
		found := false
		for _, p := range m.dns.policy {
			if slices.Contains(strings.Split(strings.TrimPrefix(p.key, "rule-set:"), ","), key) {
				found = sameList(p.vals, dnsDomestic) && target == "DIRECT" || strings.HasSuffix(p.vals[0], "#"+target)
			}
		}
		if !found {
			t.Fatal(key)
		}
	}
}
func TestPoolVariants(t *testing.T) {
	for _, closed := range []bool{true, false} {
		d := businessDoc()
		cfg := asMap(asMap(d["sensitive"])["ai"])
		if !closed {
			cfg["fail_closed"] = false
			cfg["fallback"] = "PROXY"
		}
		m := reparseText(t, dnsText(t, d))
		idx := IndexForReview(d)
		low := idx.Variants["ai"]["us1"]
		if low == "" || idx.Fronts[low] != gLow || idx.Nodes[low] != "us1" || len(m.proxies) != 3 {
			t.Fatal("low")
		}
		std := m.groups[m.gidx[poolGroupPrefix+"main"]].proxies[1]
		if idx.Fronts[std] != gStd || idx.Nodes[std] != "us1" {
			t.Fatal("shared")
		}
		if x := m.groups[m.gidx[poolGroupPrefix+"ai"]].proxies; len(x) != 1 || x[0] != low {
			t.Fatal("pool")
		}
		if slices.Contains(m.groups[m.gidx[gSelfRelay]].proxies, low) {
			t.Fatal("leaked")
		}
		tail := m.groups[m.gidx[gAI]].proxies
		if (tail[0] == "REJECT") != closed || (!closed && tail[len(tail)-1] != gProxies) {
			t.Fatal("policy")
		}
	}
}
func TestBusinessIsolation(t *testing.T) {
	for _, profile := range []string{"no_adblock", "minimal"} {
		d := businessDoc()
		delete(d, "service_routes")
		g := asMap(d["general"])
		g["rule_profile"] = profile
		g["sukka_reject"] = true
		g["business_parts"] = map[string]any{"downloads": "pool:main"}
		m := reparseText(t, dnsText(t, d))
		if m.ruleSets["sk_reject"] != "" || m.ruleSets["ads_domain"] != "" || !slices.Contains(m.rules, "RULE-SET,sk_download,"+poolGroupPrefix+"main") {
			t.Fatal("profile")
		}
		if _, ok := m.gidx["Media-JP"]; ok {
			t.Fatal("unused group")
		}
	}
	for _, bad := range []func(map[string]any){
		func(d map[string]any) { asMap(d["general"])["layered_rules"] = false },
		func(d map[string]any) {
			asMap(d["general"])["business_parts"] = map[string]any{"downloads": "pool:missing"}
		},
		func(d map[string]any) { asMap(d["general"])["business_parts"] = map[string]any{"bad": "DIRECT"} },
		func(d map[string]any) { d["airports"] = asList(d["airports"])[:1] },
		func(d map[string]any) { asMap(d["general"])["rule_profile"] = "minimal" },
	} {
		d := businessDoc()
		bad(d)
		if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
			t.Fatal("invalid accepted")
		}
	}
}

func TestBusinessSubserviceOverrides(t *testing.T) {
	d := businessDoc()
	r := asMap(d["service_routes"])
	r["google-play"] = "LOW_COST"
	r["apple-update"] = "HQ_IP"
	m := reparseText(t, dnsText(t, d))
	for _, pair := range [][2]string{
		{"RULE-SET,google-play_domain," + gCost, "RULE-SET,google_domain," + gHQ},
		{"RULE-SET,apple-update_domain," + gHQ, "RULE-SET,apple-cn_domain," + gDirect1st},
	} {
		i, j := slices.Index(m.rules, pair[0]), slices.Index(m.rules, pair[1])
		if i < 0 || j <= i || slices.Contains(m.rules[i+1:], pair[0]) {
			t.Fatal(pair)
		}
	}
}

func TestBusinessWithoutUserRules(t *testing.T) {
	d := businessDoc()
	delete(d, "custom_rules")
	delete(d, "personal_ref")
	m := reparseText(t, dnsText(t, d))
	if !slices.Contains(m.rules, "RULE-SET,sk_download,"+gCost) || !slices.Contains(m.rules, "RULE-SET,google-gemini_domain,"+gAI) {
		t.Fatal("built-in selections require user rules")
	}
	a, b := businessDoc(), businessDoc()
	asMap(b["general"])["business_parts"] = map[string]any{"downloads": "AI"}
	asMap(b["service_routes"])["google"] = "LOW_COST"
	diff := OrderDelta(a, b, nil)
	targets := diff["exits"].(map[string][2]string)
	if len(targets) != 3 || targets["part:downloads_extra"] != [2]string{"LOW_COST", "AI"} || targets["google"] != [2]string{"HQ_IP", "LOW_COST"} || targets["part:downloads"] != [2]string{"LOW_COST", "AI"} || diff["dns_changed"] != true {
		t.Fatal(targets)
	}
	if len(OrderDelta(b, b, nil)["exits"].(map[string][2]string)) != 0 {
		t.Fatal("unchanged")
	}
	// Every legacy target keeps the same tier, regardless of business defaults.
	for _, target := range []string{"REJECT", "DIRECT", "LOW_COST", "DIRECT_FIRST", "CHINA"} {
		for _, late := range []bool{true, false} {
			r := map[string]any{"type": "DOMAIN", "value": "manual.invalid", "target": target, "late": late}
			d["custom_rules"] = []any{r}
			count := 0
			for _, x := range newPlan(d).rules(d, "") {
				if x.text == customRule(r) {
					count++
					if x.seg != customTier(r, true) {
						t.Fatal("reclassified", target)
					}
				}
			}
			if count != 1 {
				t.Fatal("missing user rule", target)
			}
		}
	}
}

func TestCompactDNSBoundaries(t *testing.T) {
	m := model{rules: []string{"RULE-SET,private_domain,DIRECT", "DOMAIN,a.test," + gDirect1st, "DOMAIN,b.test,DIRECT", "RULE-SET,google_domain," + gHQ, "DOMAIN,a.test," + gHQ, "DOMAIN-SUFFIX,c.test," + gHQ, "DOMAIN,d.test,DIRECT"}, ruleSets: map[string]string{"google_domain": "domain", "private_domain": "domain"}}
	legacy, _ := layerDNS(&m, false)
	d, inline := layerDNS(&m, true)
	if len(d.policy) != len(dnsSystemKeys)+3 || len(legacy.policy) <= len(d.policy) || len(inline) != 3 {
		t.Fatal("bad policy runs")
	}
	n := 0
	for _, a := range inline {
		if slices.Contains(a, "a.test") {
			n++
		}
	}
	if n != 1 {
		t.Fatal("repeated DNS payload")
	}
	doc := businessDoc()
	v := mustV4(t, doc)
	re := reparseText(t, string(mustCompile(t, v).text))
	for i, p := range re.dns.policy {
		if strings.Contains(p.key, inlinePrefix) {
			re.dns.policy[i].vals = []string{"system"}
			break
		}
	}
	mustFind(t, checkModel(re, newPlan(v.Intent.Doc).expectOf(), ""), "dns_binding")
}

func TestIndependentDomainDNS(t *testing.T) {
	d := businessDoc()
	r := map[string]any{"type": "DOMAIN-SUFFIX", "value": "example.org", "target": "DIRECT", "priority": "force", "dns_target": "HQ_IP"}
	d["custom_rules"] = []any{r}
	delete(d, "personal_ref")
	for _, via := range []string{"HQ_IP", "pool:main", "AI", "DIRECT"} {
		r["dns_target"] = via
		m := reparseText(t, dnsText(t, d))
		q := ReviewRoute(context.Background(), d, "x.example.org", false, func(string) []byte { return nil })
		if q.Target != "DIRECT" || q.DNS != via {
			t.Fatal(q)
		}
		if hasFail(checkModel(m, newPlan(d).expectOf(), "")) {
			t.Fatal("round trip")
		}
		if via != "DIRECT" {
			for i, p := range m.dns.policy {
				if strings.HasSuffix(p.vals[0], "#"+resolveRuleTarget(via)) {
					m.dns.policy[i].vals = dnsDomestic
				}
			}
			mustFind(t, checkModel(m, newPlan(d).expectOf(), ""), "dns_binding")
		}
	}
	for _, bad := range []string{"REJECT", "pool:missing", "https://bad.invalid/", "DIRECT_FIRST"} {
		r["dns_target"] = bad
		if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
			t.Fatal("unsafe DNS", bad)
		}
	}
	r["dns_target"] = "PROXY"
	r["type"] = "DOMAIN-KEYWORD"
	if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
		t.Fatal("keyword DNS")
	}
}

func TestSourcePolicyAndManualDNS(t *testing.T) {
	d := businessDoc()
	d["custom_rules"] = []any{}
	delete(d, "personal_ref")
	raw := dnsText(t, d)
	m := reparseText(t, raw)
	if m.ruleSets["sk_reject"] != "" || m.ruleSets["ads_domain"] == "" {
		t.Fatal("default blocking")
	}
	for k, v := range sukka {
		if k == "sk_reject" {
			continue
		}
		if m.ruleSets[k] != v[0] || strings.Count(raw, sukkaBase+v[1]+".txt") != 1 {
			t.Fatal(k)
		}
	}
	if !strings.Contains(raw, "geosite/steam@cn.mrs") {
		t.Fatal("steam")
	}
	r := map[string]any{"type": "DOMAIN", "value": "files.example.org", "target": "DIRECT", "priority": "force", "dns_target": "HQ_IP"}
	d["custom_rules"] = []any{r}
	m = reparseText(t, dnsText(t, d))
	if !m.dns.followDirect {
		t.Fatal("direct DNS bypassed")
	}
	m.dns.followDirect = false
	mustFind(t, checkModel(m, newPlan(d).expectOf(), ""), "dns_binding")
	delete(r, "dns_target")
	if reparseText(t, dnsText(t, d)).dns.followDirect {
		t.Fatal("DNS not restored")
	}
	r["dns_target"] = "PROXY"
	r["target"] = "REJECT"
	if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
		t.Fatal("blocked domain resolved")
	}
	r["target"] = "DIRECT"
	delete(asMap(d["general"]), "business_rules")
	delete(asMap(d["general"]), "layered_rules")
	if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
		t.Fatal("silently ignored override")
	}
}

func TestBusinessSharedSources(t *testing.T) {
	for _, name := range []string{"sk_download", "sk_download_extra", "sk_apple", "sk_microsoft", "sk_reject"} {
		d := businessDoc()
		g := asMap(d["general"])
		g["sukka_reject"] = true
		target := "DIRECT_FIRST"
		if strings.HasPrefix(name, "sk_download") {
			target = "LOW_COST"
		} else if name == "sk_reject" {
			target = "REJECT"
		}
		spec := sukka[name]
		url := sukkaBase + spec[1] + ".txt"
		set := map[string]any{"id": "manual", "behavior": spec[0], "format": "text", "url": url, "interval_s": 43200}
		r := map[string]any{"type": "RULE-SET", "value": "manual", "target": target, "priority": "extra"}
		d["rule_sets"] = []any{set}
		d["custom_rules"] = []any{r}
		raw := dnsText(t, d)
		if strings.Count(raw, url) != 1 || strings.Contains(raw, "u-manual") || SourceMatches(d)[1].Reason != "shared" {
			t.Fatal(name)
		}
		if r["value"] != "manual" || r["priority"] != "extra" || set["url"] != url {
			t.Fatal("mutated user data")
		}
		rows, _ := inspectRows(d)
		seen := false
		for _, row := range rows {
			if row.id == 1 && strings.HasPrefix(row.text, "RULE-SET,"+name+",") {
				seen = true
			}
		}
		if !seen {
			t.Fatal("lost rule identity", name)
		}
		set["interval_s"] = 86400
		if SourceMatches(d)[1].Reason != "interval" || strings.Count(dnsText(t, d), url) != 2 {
			t.Fatal("changed cadence")
		}
		set["interval_s"] = 43200
		r["target"] = "DIRECT"
		if SourceMatches(d)[1].Reason != "target" || strings.Count(dnsText(t, d), url) != 2 {
			t.Fatal("changed destination")
		}
		r["target"] = target
		set["format"] = "yaml"
		if SourceMatches(d)[1].Reason != "format" {
			t.Fatal("parser mismatch")
		}
		set["format"] = "text"
		if name == "sk_reject" {
			g["sukka_reject"] = false
			if SourceMatches(d)[1].Reason != "inactive" {
				t.Fatal("off")
			}
		}
		r["disabled"] = true
		if len(SourceMatches(d)) != 0 {
			t.Fatal("disabled")
		}
		r["disabled"] = false
		delete(set, "url")
		set["url_ref"] = "private"
		if len(SourceMatches(d)) != 0 {
			t.Fatal("private reference")
		}
	}
}

func TestSwitchesDisableAndRestore(t *testing.T) {
	d := businessDoc()
	g := asMap(d["general"])
	g["sukka_reject"] = true
	g["business_parts"] = map[string]any{"downloads": "pool:main", "downloads_extra": "AI"}
	before := dnsText(t, d)
	g["disabled_rules"] = map[string]any{"telegram": true, "google": true, "apple-update": true, "apple-cn": true, "win-update": true, "github-copilot": true, "abema": true, "@ads": true, "@domestic": true, "@downloads": true, "@steam_cn": true, "@ms_cdn": true, "@apple_cdn": true}
	raw := dnsText(t, d)
	m := reparseText(t, raw)
	for _, key := range []string{"telegram_ip", "telegram_domain", "google_domain", "apple-update_domain", "apple-cn_domain", "win-update_domain", "github-copilot_domain", "abema_domain", "ads_domain", "sk_download", "steam_cn", "sk_apple", "sk_microsoft"} {
		if _, ok := m.ruleSets[key]; ok {
			t.Fatal("unused provider", key)
		}
		for _, p := range m.dns.policy {
			if slices.Contains(strings.Split(strings.TrimPrefix(p.key, "rule-set:"), ","), key) {
				t.Fatal("unused DNS", key)
			}
		}
	}
	if _, ok := m.gidx["Media-JP"]; ok {
		t.Fatal("unused media route")
	}
	for _, r := range []string{quicReject, innerDownload, "RULE-SET,private_domain,DIRECT", "RULE-SET,cn_domain," + gChina, "RULE-SET,sk_download_extra," + gAI, "RULE-SET,sk_reject,REJECT", "RULE-SET,google-gemini_domain," + gAI, "MATCH," + gNoMatch} {
		if !slices.Contains(m.rules, r) {
			t.Fatal(r)
		}
	}
	if strings.Contains(raw, "douyin.com") {
		t.Fatal("domestic rule still active")
	}
	delete(g, "disabled_rules")
	if dnsText(t, d) != before {
		t.Fatal("toggle lost previous exits")
	}
}
func TestSwitchesProtectCustomAndSystemRules(t *testing.T) {
	d := businessDoc()
	g := asMap(d["general"])
	g["disabled_rules"] = map[string]any{"@downloads": true}
	d["rule_sets"] = []any{map[string]any{"id": "manual", "behavior": "domain", "format": "text", "url": sukkaBase + "domainset/download.txt", "interval_s": 43200}}
	d["custom_rules"] = []any{map[string]any{"type": "RULE-SET", "value": "manual", "target": "LOW_COST"}}
	raw := dnsText(t, d)
	if strings.Count(raw, sukkaBase+"domainset/download.txt") != 1 || !strings.Contains(raw, "RULE-SET,u-manual,") || SourceMatches(d)[1].Reason != "inactive" {
		t.Fatal("user reference lost")
	}
	for _, bad := range []any{map[string]any{"private": true}, map[string]any{"cn": true}, map[string]any{"@system": true}, map[string]any{"openai": false}, "telegram"} {
		g["disabled_rules"] = bad
		if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
			t.Fatal("unsafe switch accepted")
		}
	}
}
func TestLegacySwitchFallsThrough(t *testing.T) {
	d := fixtureDoc()
	d["service_routes"] = map[string]any{"google": "HQ_IP", "alphabet": "LOW_COST"}
	asMap(d["general"])["disabled_rules"] = map[string]any{"google": true, "telegram": true}
	m := reparseText(t, dnsText(t, d))
	if m.ruleSets["google_domain"] != "" || m.ruleSets["telegram_ip"] != "" || m.ruleSets["alphabet_domain"] != "domain" {
		t.Fatal("legacy fallback")
	}
}

func TestPoolFrontFallback(t *testing.T) {
	d := businessDoc()
	normal := dnsText(t, d)
	if strings.Contains(normal, gLowOnly) || strings.Contains(normal, "empty-fallback") {
		t.Fatal("legacy front changed")
	}
	pool := map[string]any{"id": "strict", "front": "low_cost_only", "members": []any{"us1"}, "strategy": "fallback"}
	d["self_pools"] = append(asList(d["self_pools"]), pool)
	for _, closed := range []bool{true, false} {
		cfg := asMap(asMap(d["sensitive"])["ai"])
		cfg["pools"] = []any{"strict"}
		if !closed {
			cfg["fail_closed"] = false
			cfg["fallback"] = "PROXY"
		}
		m := reparseText(t, dnsText(t, d))
		idx := IndexForReview(d)
		for id, front := range map[string]string{"strict": gLowOnly, "ai": gLow, "main": gStd} {
			name := idx.Variants[id]["us1"]
			if id == "main" {
				name = groupOf(m, poolGroupPrefix+id).proxies[1]
			}
			if idx.Fronts[name] != front || idx.Nodes[name] != "us1" || !slices.Contains(groupOf(m, poolGroupPrefix+id).proxies, name) {
				t.Fatal("shared node", id)
			}
		}
		low, strict := groupOf(m, gLow), groupOf(m, gLowOnly)
		if len(low.proxies) != 2 || low.proxies[1] != gStd || !slices.Equal(strict.proxies, []string{"REJECT", low.proxies[0]}) || groupOf(m, low.proxies[0]).emptyFallback != "REJECT" {
			t.Fatal("front paths")
		}
		ai := groupOf(m, gAI).proxies
		if (ai[0] == "REJECT") != closed || (!closed && ai[len(ai)-1] != gProxies) {
			t.Fatal("outer policy")
		}
		exp := newPlan(d).expectOf()
		strict.proxies = append(strict.proxies, gStd)
		mustFind(t, checkModel(m, exp, ""), "i2_strict_front")
		strict.proxies = strict.proxies[:2]
		groupOf(m, low.proxies[0]).emptyFallback = ""
		mustFind(t, checkModel(m, exp, ""), "i2_strict_front")
	}
	delete(asMap(asList(d["self_pools"])[1]), "front")
	d["airports"] = asList(d["airports"])[:1]
	if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
		t.Fatal("missing low cost role")
	}
}

func TestStrictFrontKeepsLowCostOrder(t *testing.T) {
	d := businessDoc()
	asMap(asList(d["self_nodes"])[1])["via"] = map[string]any{"role": "low_cost"}
	asMap(asList(d["self_pools"])[1])["front"] = "low_cost_only"
	d["airports"] = append(asList(d["airports"]), map[string]any{"id": "c", "role": "low_cost", "priority": 3})
	m := newPlan(d).build()
	if !slices.Equal(groupOf(m, gLowOnly).proxies, []string{"REJECT", subGroupPrefix + "b", subGroupPrefix + "c"}) {
		t.Fatal("low-cost priority lost")
	}
	original := groupOf(m, poolGroupPrefix+"main").proxies[1]
	variant := groupOf(m, poolGroupPrefix+"ai").proxies[0]
	if original == variant || m.proxies[m.pidx[original]].dialer != gLow || m.proxies[m.pidx[variant]].dialer != gLowOnly {
		t.Fatal("strict pool reused a node that permits standard fallback")
	}
}

func TestStrictFrontRecovery(t *testing.T) {
	d := businessDoc()
	before, _ := RecoveryPools([]byte(dnsText(t, d)))
	asMap(asList(d["self_pools"])[1])["front"] = "low_cost_only"
	after, _ := RecoveryPools([]byte(dnsText(t, d)))
	if !slices.Equal(after, append([]string{subGroupPrefix + "b"}, before...)) {
		t.Fatal("refresh only the low-cost group before landing pools")
	}
	for _, preset := range []string{"standard", "weak"} {
		asMap(d["general"])["network_preset"] = preset
		p := newPlan(d)
		m := p.build()
		s := p.probeFor(m, *groupOf(m, gLowOnly))
		if s.lazy || preset == "standard" && s.interval != 60 || preset == "weak" && s.interval != 75 {
			t.Fatal("strict front probe policy", preset, s)
		}
	}
}

func TestWeakFrontRecoveryScope(t *testing.T) {
	d := businessDoc()
	asMap(d["general"])["network_preset"] = "weak"
	asMap(asList(d["self_pools"])[1])["front"] = "low_cost_only"
	hq := asMap(asMap(d["sensitive"])["hq_ip"])
	hq["fail_closed"], hq["fallback"] = false, "PROXY"
	for _, shared := range []bool{false, true} {
		if shared {
			hq["pools"] = []any{"ai"}
		}
		p := newPlan(d)
		m := reparseText(t, dnsText(t, d))
		for _, g := range m.groups {
			want := staggered(p.health, g.name)
			switch g.name {
			case gLowOnly:
				want = 75
			case gAI:
				want = 90
			case gHQ:
				if shared {
					want = 97
				}
			}
			got := p.probeFor(m, g)
			if got.interval != want || got.lazy != (g.name != gAI && g.name != gLowOnly) {
				t.Fatal("unexpected schedule", g.name, got)
			}
		}
		if groupOf(m, gAI).proxies[0] != "REJECT" || !slices.Contains(groupOf(m, gHQ).proxies, gProxies) {
			t.Fatal("business policy changed")
		}
		for _, sub := range p.subs {
			if sub.health < weakHealthFloor {
				t.Fatal("subscription probing accelerated")
			}
		}
	}
}
