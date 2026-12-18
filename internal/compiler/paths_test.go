// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"slices"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

type pathMap = map[string]any

func pathDoc() pathMap {
	d := selfHostedDoc()
	d["front_groups"] = []any{pathMap{"id": "home", "members": []any{"node:hk1"}, "fallback": "reject"}}
	n := asMap(asList(d["self_nodes"])[1])
	n["mode"] = "relay"
	n["via"] = pathMap{"front_group": "home"}
	d["exit_groups"] = []any{pathMap{"id": "music", "members": []any{"pool:main"}, "fail_closed": true}}
	d["service_routes"] = pathMap{"spotify": "exit:music"}
	asMap(d["general"])["layered_rules"] = true
	asMap(asList(d["custom_rules"])[1])["target"] = "exit:music"
	return d
}
func TestSingleHopSelf(t *testing.T) {
	d := pathDoc()
	text := dnsText(t, d)
	m := reparseText(t, text)
	g := m.groups[m.gidx["Front-home"]]
	pools, groups := RecoveryPools([]byte(text))
	if len(pools) == 0 || pools[0] != g.proxies[1] || slices.Contains(pools, g.name) || !slices.Contains(groups, "Exit-music") {
		t.Fatal("recovery targets", pools, groups)
	}
	if len(g.proxies) != 2 || g.proxies[0] != "REJECT" || m.proxies[m.pidx[g.proxies[1]]].dialer != "" || m.proxies[1].dialer != "Front-home" {
		t.Fatal("wrong first hop")
	}
	if !strings.Contains(text, "RULE-SET,spotify_domain,Exit-music") || !strings.Contains(text, "#Exit-music") || !slices.Equal(groupOf(m, "Exit-music").proxies, []string{"REJECT", poolGroupPrefix + "main"}) {
		t.Fatal("exit routing or DNS")
	}
	// Re-reading a tampered group must fail even if the resulting graph is acyclic.
	m.groups[m.gidx["Front-home"]].proxies = []string{"DIRECT"}
	if !hasFail(checkModel(m, newPlan(d).expectOf(), "")) {
		t.Fatal("tamper accepted")
	}
}
func TestSingleHopMixed(t *testing.T) {
	d := fixtureDoc()
	asMap(asMap(asList(d["self_nodes"])[1])["via"])["region"] = "JP"
	d["front_groups"] = []any{pathMap{"id": "hub", "members": []any{"node:hk1", "sub:b:HK"}, "fallback": "standard"}}
	pool := asMap(asList(d["self_pools"])[1])
	pool["members"] = []any{}
	pool["auto"] = pathMap{"region": "US", "mode": "relay"}
	pool["front_group"] = "hub"
	d["exit_groups"] = []any{pathMap{"id": "games", "members": []any{"pool:ai", "sub:b:JP"}, "fail_closed": false}}
	m := reparseText(t, dnsText(t, d))
	if !slices.Equal(groupOf(m, "FrontRole-standard-JP").proxies, []string{"REJECT", regionGroup("JP", "a")}) {
		t.Fatal("role/region")
	}
	if !slices.Equal(groupOf(m, "Exit-games").proxies, []string{poolGroupPrefix + "ai", regionGroup("JP", "b"), gProxies}) {
		t.Fatal("exit order")
	}
	if groupOf(m, regionGroup("HK", "b")).emptyFallback != "REJECT" {
		t.Fatal("empty provider leak")
	}
	a := groupOf(m, poolGroupPrefix+"ai").proxies
	if len(a) != 1 || m.proxies[m.pidx[a[0]]].dialer != "Front-hub" || m.proxies[1].dialer != "FrontRole-standard-JP" {
		t.Fatal("pool override leaked")
	}
	if !slices.Equal(groupOf(m, "Front-hub").proxies, []string{m.proxies[0].name, regionGroup("HK", "b"), gStd}) {
		t.Fatal("mixed order")
	}
}
func TestSingleHopInvalid(t *testing.T) {
	for _, s := range []string{"node:hy1", "node:unknown", "front:home", "pool:main", "exit:music", "sub:missing", "DIRECT"} {
		d := pathDoc()
		asMap(asList(d["front_groups"])[0])["members"] = []any{s}
		if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
			t.Fatal(s)
		}
	}
	for k, fn := range map[string]func(pathMap){
		"same-node":       func(d pathMap) { asMap(asList(d["self_pools"])[0])["front_group"] = "home" },
		"same-credential": func(d pathMap) { asMap(asList(d["self_nodes"])[1])["node_ref"] = "node_hk_old" },
		"auto-self": func(d pathMap) {
			g := asMap(asList(d["self_pools"])[1])
			g["members"] = []any{}
			g["auto"] = pathMap{}
			g["front_group"] = "home"
		},
		"dangling": func(d pathMap) { delete(d, "front_groups") },
		"nested":   func(d pathMap) { asMap(asList(d["exit_groups"])[0])["members"] = []any{"exit:music"} },
		"empty-auto": func(d pathMap) {
			g := asMap(asList(d["self_pools"])[1])
			g["members"] = []any{}
			g["auto"] = pathMap{"region": "KR"}
		},
		"no-std": func(d pathMap) { asMap(asList(d["front_groups"])[0])["fallback"] = "standard" },
	} {
		d := pathDoc()
		fn(d)
		if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
			t.Fatal(k)
		}
	}
}

func TestSingleHopAutoAndFallback(t *testing.T) {
	d := fixtureDoc()
	d["front_groups"] = []any{pathMap{"id": "hop", "members": []any{"node:hk1"}, "fallback": "direct"}}
	p := asMap(asList(d["self_pools"])[1])
	p["members"] = []any{}
	p["auto"] = pathMap{"exclude": []any{"hk1"}}
	p["front_group"] = "hop"
	m := reparseText(t, dnsText(t, d))
	if !slices.Equal(groupOf(m, frontPrefix+"hop").proxies, []string{m.proxies[0].name, "DIRECT"}) {
		t.Fatal("explicit direct fallback")
	}
	idx := IndexForReview(d)
	if !slices.Equal(idx.Members["ai"], []string{"us1"}) || idx.Fronts[idx.Variants["ai"]["us1"]] != "Front-hop" {
		t.Fatal("resolved members or override")
	}
	delete(p, "front_group")
	p["auto"] = pathMap{"region": "US"}
	asMap(asList(d["self_nodes"])[1])["region"] = "JP"
	if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
		t.Fatal("empty dynamic pool")
	}
	asMap(asList(d["self_nodes"])[0])["region"] = "US"
	if got := IndexForReview(d).Members["ai"]; !slices.Equal(got, []string{"hk1"}) {
		t.Fatal(got)
	}
}
func TestSingleHopPlan(t *testing.T) {
	plan := pathMap{"profile": "standard", "exits": []any{"music"}, "pools": []any{"main"}, "routes": pathMap{"spotify": "exit:music"}, "target": "exit:music", "parent": "spotify"}
	if _, ok := intent.PlanServices(plan); !ok {
		t.Fatal("valid exit rejected")
	}
	delete(plan, "exits")
	if _, ok := intent.PlanServices(plan); ok {
		t.Fatal("undefined exit accepted")
	}
}

func TestFastExitSchedule(t *testing.T) {
	for _, weak := range []bool{false, true} {
		d := pathDoc()
		if weak {
			asMap(d["general"])["network_preset"] = "weak"
		}
		original := dnsText(t, d)
		exit := asMap(asList(d["exit_groups"])[0])
		if len(IndexForReview(d).FastExits) != 0 {
			t.Fatal("legacy exit enrolled")
		}
		exit["fast_recovery"] = "true"
		if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
			t.Fatal("accepted non-boolean")
		}
		for _, enabled := range []bool{false, true} {
			exit["fast_recovery"] = enabled
			md := mustV4(t, d)
			if string(mustCompile(t, md).text) != original {
				t.Fatal("changed Mihomo health checks, routes or DNS")
			}
			idx := IndexForReview(md.Intent.Doc)
			if slices.Contains(idx.FastExits, "exit:music") != enabled || len(idx.FastFronts) != 0 {
				t.Fatal("opt-in isolation", idx.FastExits, idx.FastFronts)
			}
			if enabled && (!slices.Equal(idx.FlowParents["Exit-music"], []string{"REJECT", poolGroupPrefix + "main"}) ||
				len(idx.RecoveryFronts["Front-home"]) != 2 || idx.RecoveryFronts["Front-home"][0] != "REJECT") {
				t.Fatal("no verified path for named group")
			}
		}
	}
}

func TestFastExitSubscriptionOnly(t *testing.T) {
	d := fixtureDoc()
	for _, name := range []string{"self_nodes", "self_pools", "sensitive", "custom_rules"} {
		delete(d, name)
	}
	d["general"] = pathMap{}
	group := pathMap{"id": "concert", "members": []any{"sub:b:JP", "sub:a"}, "fail_closed": false}
	d["exit_groups"] = []any{group}
	d["service_routes"] = pathMap{"spotify": "exit:concert"}
	original := dnsText(t, d)
	group["fast_recovery"] = true
	md := mustV4(t, d)
	idx := IndexForReview(md.Intent.Doc)
	if string(mustCompile(t, md).text) != original || len(idx.Pools) != 0 ||
		!slices.Equal(idx.FlowParents["Exit-concert"], []string{regionGroup("JP", "b"), subGroupPrefix + "a", gProxies}) {
		t.Fatal("lost subscription-only path", idx.FlowParents)
	}
}

func TestFastFrontSchedule(t *testing.T) {
	d := pathDoc()
	original := dnsText(t, d)
	front := asMap(asList(d["front_groups"])[0])
	front["fast_recovery"] = false
	if dnsText(t, d) != original || len(IndexForReview(d).FastFronts) > 0 {
		t.Fatal("off changed generation")
	}
	front["fast_recovery"] = "true"
	if len(intent.Validate(d, fixtureStore(t)).Errors) == 0 {
		t.Fatal("accepted string flag")
	}
	front["fast_recovery"] = true
	for _, weak := range []bool{false, true} {
		if weak {
			asMap(d["general"])["network_preset"] = "weak"
		}
		p := newPlan(d)
		m := p.build()
		idx := IndexForReview(d)
		if len(idx.FastFronts) != 1 || !slices.Equal(idx.FrontPools["Front-home"], []string{poolGroupPrefix + "main"}) {
			t.Fatal("missing observer")
		}
		for _, name := range []string{"Front-home", poolGroupPrefix + "main", "Exit-music"} {
			g := *groupOf(m, name)
			s := p.probeFor(m, g)
			want := staggered(p.health, name)
			if s.lazy != (name == poolGroupPrefix+"main") || s.interval != want || s.failed != "2" {
				t.Fatal(name, s)
			}
		}
		if !p.probeFor(m, *groupOf(m, poolGroupPrefix+"ai")).lazy {
			t.Fatal("unrelated group changed")
		}
		if !strings.Contains(dnsText(t, d), "#Exit-music") {
			t.Fatal("dns")
		}
	}
	// An explicit direct pool override must sever the acceleration path.
	pool := asMap(asList(d["self_pools"])[0])
	pool["front"] = "direct"
	p := newPlan(d)
	p.build()
	if len(p.fastPaths) != 1 {
		t.Fatal("ignored direct pool override", p.fastPaths)
	}
	pool["front_group"] = "home"
	delete(pool, "front")
	pool["members"] = []any{"hy1"}
	p = newPlan(d)
	p.build()
	for _, weak := range []bool{true, false} {
		if !weak {
			delete(asMap(d["general"]), "network_preset")
		}
		p = newPlan(d)
		m := p.build()
		g := *groupOf(m, poolGroupPrefix+"main")
		want := 30
		if weak {
			want *= 2
		}
		if s := p.probeFor(m, g); s.interval != want || !s.lazy {
			t.Fatal("active pool", s)
		}
		for _, n := range []int{2, 3, 4} {
			g.proxies = append(g.proxies, g.proxies[0])
			tick := want * n
			if n > 3 {
				tick = staggered(p.health, g.name)
			}
			if s := p.probeFor(m, g); s.interval != tick {
				t.Fatal(n, s)
			}
		}
	}
	if len(p.fastPaths) != 3 {
		t.Fatal("missing linked groups", p.fastPaths)
	}
}

func TestFastFrontSharedProbe(t *testing.T) {
	d := pathDoc()
	asMap(asList(d["self_pools"])[0])["members"] = []any{"hy1"}
	front := asMap(asList(d["front_groups"])[0])
	front["fast_recovery"] = true
	for _, k := range []string{"ai", "hq_ip"} {
		asMap(d["sensitive"])[k] = pathMap{"pools": []any{"main"}, "fail_closed": true, "fast_recovery": true}
	}
	media := pathMap{}
	for _, k := range []string{"youtube", "netflix", "stream"} {
		media[k] = pathMap{"members": []any{"pool:main"}, "fail_closed": true}
	}
	general := asMap(d["general"])
	general["media_exits"] = media
	check := func(lazy ...string) {
		t.Helper()
		p := newPlan(d)
		m := p.build()
		for _, name := range []string{gYouTube, gNetflix, gStream, gAI, gHQ, "Front-home", "Exit-music"} {
			g := *groupOf(m, name)
			s := p.probeFor(m, g)
			if s.lazy != slices.Contains(lazy, name) {
				t.Fatalf("%s: lazy=%v, expected only %v", name, s.lazy, lazy)
			}
		}
	}
	check(gNetflix, gStream, gAI, gHQ)
	asMap(media["youtube"])["service_probe"] = true
	check(gStream, gAI, gHQ)
	asMap(media["netflix"])["fail_closed"] = false
	check(gAI, gHQ)
	asMap(media["stream"])["members"] = []any{"pool:ai"}
	check(gHQ)
	front["fast_recovery"] = false
	check()
}
