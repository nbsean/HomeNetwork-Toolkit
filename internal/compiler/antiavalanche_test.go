package compiler

import (
	"strings"
	"testing"
)

// B1 (v1.2.0) L1 anti-avalanche defaults: lazy probing, a bounded probe
// timeout and a failure limit on every non-select group. Synthetic
// fixtures only.

// section returns the text between the top-level key "from:" and "to:".
func section(t *testing.T, text, from, to string) string {
	t.Helper()
	i := strings.Index(text, "\n"+from+":\n")
	j := strings.Index(text, "\n"+to+":\n")
	if i < 0 || j < i {
		t.Fatalf("section %s..%s not found", from, to)
	}
	return text[i : j+1]
}

// groupBlocks splits the proxy-groups section into one block per group.
func groupBlocks(t *testing.T, text string) []string {
	t.Helper()
	parts := strings.Split(section(t, text, "proxy-groups", "rule-providers"), "\n  - name: ")
	if len(parts) < 2 {
		t.Fatal("no groups rendered")
	}
	out := parts[1:]
	for i := range out {
		out[i] = strings.TrimRight(out[i], "\n") + "\n"
	}
	return out
}

// providerBlocks splits the proxy-providers section into provider blocks.
func providerBlocks(t *testing.T, text string) []string {
	t.Helper()
	var out []string
	for _, b := range strings.Split(section(t, text, "proxy-providers", "proxy-groups"), "\n  sub_") {
		if strings.Contains(b, "    type: http\n") {
			out = append(out, strings.TrimRight(b, "\n")+"\n")
		}
	}
	return out
}

// b1Normalize undoes the B1 change classes on a rendered config so the
// rest can be pinned to the 1.0.0-20 output: the timeout and
// max-failed-times lines are dropped, every group interval is put back to
// health, and every region group block (<R>-<id>, <R>-主备) is removed
// (B1 prunes them; a kept one is dropped from both sides alike).
func b1Normalize(t *testing.T, text string, health int) string {
	t.Helper()
	i := strings.Index(text, "\nproxy-groups:\n")
	j := strings.Index(text, "\nrule-providers:\n")
	if i < 0 || j < i {
		t.Fatal("proxy-groups section not found")
	}
	var b strings.Builder
	b.WriteString(text[:i] + "\nproxy-groups:\n")
	for _, g := range strings.Split(text[i+len("\nproxy-groups:\n"):j+1], "  - name: ")[1:] {
		name, _, _ := strings.Cut(g, "\n")
		if n := strings.Trim(name, `"`); regionGroupID(n) != "" || strings.HasSuffix(n, backupSuffix) {
			continue
		}
		b.WriteString("  - name: ")
		for _, l := range strings.SplitAfter(g, "\n") {
			switch {
			case l == "    timeout: "+groupTimeoutMS+"\n", l == "    max-failed-times: "+groupMaxFailed+"\n":
			case strings.HasPrefix(l, "    interval: "):
				b.WriteString("    interval: " + itoa(health) + "\n")
			default:
				b.WriteString(l)
			}
		}
	}
	b.WriteString(text[j+1:])
	return b.String()
}

func antiAvalancheDocs() map[string]map[string]any {
	return map[string]map[string]any{"two-subs": fixtureDoc(), "fw3": fw3Doc(), "load-balance": smartDoc()}
}

func TestLazyOnEveryNonSelectGroupAndProviderHealthCheck(t *testing.T) {
	for name, doc := range antiAvalancheDocs() {
		text := string(mustCompile(t, mustV4(t, doc)).text)
		nonSelect := 0
		for _, b := range groupBlocks(t, text) {
			if strings.Contains(b, "\n    type: select\n") {
				if strings.Contains(b, "    lazy:") {
					t.Fatalf("%s: select group carries lazy: %s", name, b)
				}
				continue
			}
			nonSelect++
			if isDownloadBlock(b) || isGuardedBlock(b) {
				if !strings.Contains(b, "\n    lazy: false\n") {
					t.Fatalf("%s: download and guarded groups must probe eagerly: %s", name, b)
				}
				continue
			}
			if strings.Count(b, "\n    lazy: true\n") != 1 {
				t.Fatalf("%s: non-select group without lazy: true: %s", name, b)
			}
		}
		if nonSelect == 0 {
			t.Fatalf("%s: fixture renders no non-select group", name)
		}
		ps := providerBlocks(t, text)
		if len(ps) == 0 {
			t.Fatalf("%s: no provider rendered", name)
		}
		for _, b := range ps {
			hc := b[strings.Index(b, "    health-check:\n"):]
			if !strings.Contains(hc, "\n      lazy: true\n") {
				t.Fatalf("%s: provider health-check without lazy: true: %s", name, b)
			}
		}
	}
}

func TestTimeoutAndMaxFailedOnEveryNonSelectGroup(t *testing.T) {
	for name, doc := range antiAvalancheDocs() {
		text := string(mustCompile(t, mustV4(t, doc)).text)
		for _, b := range groupBlocks(t, text) {
			sel := strings.Contains(b, "\n    type: select\n")
			to := strings.Count(b, "\n    timeout: 5000\n")
			mf := strings.Count(b, "\n    max-failed-times: 5\n")
			if sel && (strings.Contains(b, "timeout:") || strings.Contains(b, "max-failed-times:")) {
				t.Fatalf("%s: select group carries probe keys: %s", name, b)
			}
			if !sel && (to != 1 || mf != 1) {
				t.Fatalf("%s: non-select group needs timeout: 5000 and max-failed-times: 5: %s", name, b)
			}
		}
		// Group-level only: the provider health-check block is unchanged.
		for _, b := range providerBlocks(t, text) {
			if strings.Contains(b, "timeout") || strings.Contains(b, "max-failed-times") {
				t.Fatalf("%s: provider carries group-only keys: %s", name, b)
			}
		}
	}
}

func TestStaggeredIntervalDeterministicAndBounded(t *testing.T) {
	names := []string{gStd, gLow, gGlobal, gProxies, gCost, gSelfDirect, gSelfRelay, gAI, gHQ,
		subGroupPrefix + "a", subGroupPrefix + "b", poolGroupPrefix + "main", "🇭🇰 HK-a", "🇭🇰 HK-主备", ""}
	for _, health := range []int{60, 61, 99, 100, 300, 600, 1800, 3500, 3600} {
		span := health / 10
		seen := map[int]bool{}
		for _, n := range names {
			v := staggered(health, n)
			if v != staggered(health, n) {
				t.Fatalf("%d %q: not deterministic", health, n)
			}
			if v < health-span || v > health+span || v < 60 || v > 3600 {
				t.Fatalf("%d %q: %d outside ±10%% / [60,3600]", health, n, v)
			}
			seen[v] = true
		}
		if health >= 300 && len(seen) < 4 {
			t.Fatalf("%d: only %d distinct intervals over %d groups", health, len(seen), len(names))
		}
	}
	// Pinned values: the formula itself is part of the contract.
	for _, c := range []struct {
		health int
		name   string
		want   int
	}{{300, "", 300 + int(uint32(2166136261)%61) - 30}, {300, gStd, 298}, {300, gGlobal, 273}, {300, gSelfRelay, 313},
		{300, subGroupPrefix + "a", 277}, {60, gGlobal, 66}, {3600, gStd, 3446}, {3600, gGlobal, 3600}} {
		if got := staggered(c.health, c.name); got != c.want {
			t.Fatalf("%d %q: %d want %d", c.health, c.name, got, c.want)
		}
	}
	if staggered(60, gStd) < 60 || staggered(3600, gStd) > 3600 {
		t.Fatal("clamp")
	}
}

func TestRenderedGroupIntervalsStaggered(t *testing.T) {
	for _, health := range []int{60, 300, 3600} {
		doc := fixtureDoc()
		doc["general"].(map[string]any)["health_interval_s"] = health
		text := string(mustCompile(t, mustV4(t, doc)).text)
		again := string(mustCompile(t, mustV4(t, doc)).text)
		if text != again {
			t.Fatalf("%d: compile not deterministic", health)
		}
		distinct := map[string]bool{}
		for _, b := range groupBlocks(t, text) {
			if strings.Contains(b, "\n    type: select\n") || isDownloadBlock(b) {
				continue
			}
			name, _, _ := strings.Cut(b, "\n")
			want := "\n    interval: " + itoa(staggered(health, strings.Trim(name, `"`))) + "\n"
			if !strings.Contains(b, want) {
				t.Fatalf("%d: group %s: want%s", health, name, want)
			}
			distinct[want] = true
		}
		if health == 300 && len(distinct) < 3 {
			t.Fatalf("%d: intervals not staggered: %v", health, distinct)
		}
		// Provider health-check keeps the plain interval.
		for _, b := range providerBlocks(t, text) {
			if !strings.Contains(b, "\n      interval: "+itoa(health)+"\n") {
				t.Fatalf("%d: provider health-check interval changed: %s", health, b)
			}
		}
	}
}

// isDownloadBlock: the v2.1.0 download group (fixed interval, lazy false).
func isDownloadBlock(b string) bool { return strings.HasPrefix(b, `"`+gDownload+`"`) }

func isGuardedBlock(b string) bool {
	return (strings.HasPrefix(b, q(gAI)) || strings.HasPrefix(b, q(gHQ))) &&
		strings.Contains(b, "    proxies:\n      - \"REJECT\"\n      - ")
}

// Move the single guard back to the tail and restore lazy probing for the historical
// byte-for-byte checks. All other fields still contribute to the old hashes.
func withoutRejectGuard(t *testing.T, text string) string {
	t.Helper()
	for _, block := range groupBlocks(t, text) {
		if isGuardedBlock(block) {
			if strings.Count(block, "      - \"REJECT\"\n") != 1 {
				t.Fatal("duplicate guard")
			}
			original := strings.Replace(block, "      - \"REJECT\"\n", "", 1)
			original = strings.Replace(original, "    url:", "      - \"REJECT\"\n    url:", 1)
			original = strings.Replace(original, "    lazy: false", "    lazy: true", 1)
			text = strings.Replace(text, block, original, 1)
		}
	}
	return text
}

func TestQuickRecoveryOptIn(t *testing.T) {
	d := fixtureDoc()
	legacy := dnsText(t, d)
	for _, s := range []string{"ai", "hq_ip"} {
		asMap(asMap(d["sensitive"])[s])["fast_recovery"] = true
	}
	got := dnsText(t, d)
	for i, b := range groupBlocks(t, got) {
		switch {
		case strings.HasPrefix(b, q(gAI)+"\n"), strings.HasPrefix(b, q(gHQ)+"\n"):
			seconds := "69"
			if strings.HasPrefix(b, q(gHQ)) {
				seconds = "72"
			}
			if !strings.Contains(b, "interval: "+seconds+"\n") || !strings.Contains(b, "lazy: false") || !strings.Contains(b, "max-failed-times: 2\n") {
				t.Fatal("missing fast checks")
			}
		default:
			if groupBlocks(t, legacy)[i] != b {
				t.Fatal("another group changed")
			}
		}
	}
	if groupSig(reparseText(t, got), nil) != groupSig(reparseText(t, legacy), nil) {
		t.Fatal("fallback changed")
	}
	asMap(d["general"])["network_preset"] = "weak"
	weak := dnsText(t, d)
	for _, s := range []string{"ai", "hq_ip"} {
		delete(asMap(asMap(d["sensitive"])[s]), "fast_recovery")
	}
	if weak != dnsText(t, d) {
		t.Fatal("weak preset changed")
	}
}

func TestSharedQuickRecovery(t *testing.T) {
	for _, flip := range []bool{false, true} {
		d := fixtureDoc()
		fail, allow := "ai", "hq_ip"
		guard, backup := gAI, gHQ
		if flip {
			fail, allow = allow, fail
			guard, backup = backup, guard
		}
		cfg := asMap(d["sensitive"])
		cfg[fail] = map[string]any{"pools": []any{"main", "ai"}, "fail_closed": true}
		cfg[allow] = map[string]any{"pools": []any{"main", "ai"}, "fail_closed": false, "fallback": "PROXY"}
		normal := dnsText(t, d)
		for _, k := range []string{fail, allow} {
			asMap(cfg[k])["fast_recovery"] = true
		}
		got := dnsText(t, d)
		check := func(name, block string, interval int, timeout string, lazy bool) {
			t.Helper()
			for _, line := range []string{"interval: " + itoa(interval), "lazy: " + boolWord(lazy), "timeout: " + timeout, "max-failed-times: 2"} {
				if !strings.Contains(block, "\n    "+line+"\n") {
					t.Fatalf("%s lacks %s", name, line)
				}
			}
		}
		interval := map[string]int{gAI: 69, gHQ: 72}
		base := groupBlocks(t, normal)
		for i, block := range groupBlocks(t, got) {
			switch {
			case strings.HasPrefix(block, q(guard)+"\n"):
				check(guard, block, interval[guard], groupTimeoutMS, false)
			case strings.HasPrefix(block, q(backup)+"\n"):
				check(backup, block, interval[backup], groupTimeoutMS, false)
			case base[i] != block:
				t.Fatal("unrelated group changed")
			}
		}
		a, b := reparseText(t, normal), reparseText(t, got)
		if groupSig(a, nil) != groupSig(b, nil) || !sameList(a.rules, b.rules) || dnsSig(a.dns) != dnsSig(b.dns) {
			t.Fatal("routing or DNS changed")
		}
		for _, tc := range []string{"order", "subset", "off", "weak", "two-guards", "two-backups"} {
			c := layeredDoc()
			x := map[string]any{"pools": []any{"main", "ai"}, "fail_closed": true, "fast_recovery": true}
			y := map[string]any{"pools": []any{"main", "ai"}, "fail_closed": false, "fallback": "PROXY", "fast_recovery": true}
			switch tc {
			case "order":
				y["pools"] = []any{"ai", "main"}
			case "subset":
				y["pools"] = []any{"main"}
			case "off":
				delete(x, "fast_recovery")
			case "weak":
				asMap(c["general"])["network_preset"] = "weak"
			case "two-guards":
				y["fail_closed"] = true
				delete(y, "fallback")
			case "two-backups":
				x["fail_closed"] = false
				x["fallback"] = "PROXY"
			}
			c["sensitive"] = map[string]any{fail: x, allow: y}
			if strings.Contains(dnsText(t, c), "timeout: 3500\n") {
				t.Fatal("unexpected scheduling change", tc)
			}
		}
	}
}

func TestBoundFallbackChecksFailureEarly(t *testing.T) {
	for _, preset := range []string{"", "weak"} {
		for _, id := range []string{"ai", "hq_ip"} {
			d := fixtureDoc()
			if preset != "" {
				asMap(d["general"])["network_preset"] = preset
			}
			cfg := asMap(asMap(d["sensitive"])[id])
			cfg["fail_closed"] = false
			cfg["fallback"] = "PROXY"
			p := newPlan(d)
			m := p.build()
			name := gAI
			if id == "hq_ip" {
				name = gHQ
			}
			for _, g := range m.groups {
				check := p.probeFor(m, g)
				want := groupMaxFailed
				if g.name == name {
					want = "2"
				}
				if check.failed != want || check.timeout != groupTimeoutMS || check.interval != staggered(p.health, g.name) {
					t.Fatal("unrelated schedule change", g.name, check)
				}
				if g.name == name && (!check.lazy || g.proxies[len(g.proxies)-1] != gProxies) {
					t.Fatal("lost fallback")
				}
			}
			if !strings.Contains(dnsText(t, d), "max-failed-times: 2\n") {
				t.Fatal("missing failure trigger")
			}
			cfg["pools"] = []any{}
			if strings.Contains(dnsText(t, d), "max-failed-times: 2\n") {
				t.Fatal("no primary pool to recover")
			}
		}
	}
}

func TestWeakRecoveryOrderUsesExistingGroups(t *testing.T) {
	d := fixtureDoc()
	asMap(d["general"])["network_preset"] = "weak"
	before := dnsText(t, d)
	for _, key := range []string{"ai", "hq_ip"} {
		asMap(asMap(d["sensitive"])[key])["fast_recovery"] = true
	}
	idx := IndexForReview(d)
	m := newPlan(d).build()
	if len(idx.FastFronts) != 0 || len(idx.RecoveryFronts[gStd]) == 0 || dnsText(t, d) != before {
		t.Fatal("changed core schedule or armed a front")
	}
	g := m.groups[m.gidx[gStd]]
	for i, v := range g.proxies {
		if idx.RecoveryFronts[gStd][i] != v {
			t.Fatal("standard order changed")
		}
	}
}
