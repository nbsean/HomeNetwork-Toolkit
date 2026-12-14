package compiler

import (
	"strconv"
	"strings"
	"testing"
)

// Negative tests of the invariants. Models are built directly so each test
// isolates exactly one violation; the same checker runs on compile and on
// the I-5 re-read, so these also cover the re-check path.

func baseModel(t *testing.T) (*model, expect) {
	md := mustV4(t, fixtureDoc())
	p := newPlan(md.Intent.Doc)
	m := p.build()
	m.setRules(p.rules(md.Intent.Doc, ""), false) // PR-DNS: also derives ruleSets + dns
	if fs := checkModel(m, p.expectOf(), ""); hasFail(fs) {
		t.Fatalf("base model must be clean: %v", fs)
	}
	return m, p.expectOf()
}

func mustFind(t *testing.T, fs []Finding, code string) {
	t.Helper()
	if !codesOf(fs)[code] {
		t.Fatalf("want %s, got %v", code, fs)
	}
}

func groupOf(m *model, name string) *group { return &m.groups[m.gidx[name]] }

func TestInvariantI1RejectsCycle(t *testing.T) {
	m, e := baseModel(t)
	g := groupOf(m, gStd)
	g.proxies = append(g.proxies, gLow) // 💰 低成本前置 already points at 🚀 标准前置
	mustFind(t, checkModel(m, e, ""), "i1_cycle")
}

func TestInvariantI1RejectsDialerCycle(t *testing.T) {
	m, e := baseModel(t)
	// relay node -> 🛡️ 自建中转 -> relay node: a cycle through dialer-proxy.
	m.proxies[m.pidx["US-Self-Relay-us1"]].dialer = gSelfRelay
	mustFind(t, checkModel(m, e, ""), "i1_cycle")
}

func TestInvariantI1RejectsIncludeAll(t *testing.T) {
	m, e := baseModel(t)
	groupOf(m, gProxies).includeAll = true
	mustFind(t, checkModel(m, e, ""), "i1_include_all")
}

func TestInvariantI2RejectsFrontendReachingSelf(t *testing.T) {
	m, e := baseModel(t)
	g := groupOf(m, gStd)
	g.proxies = append(g.proxies, gSelfDirect)
	mustFind(t, checkModel(m, e, ""), "i2_frontend_reaches_self")
	m2, _ := baseModel(t)
	groupOf(m2, subGroupPrefix+"a").proxies = []string{"HK-Self-Direct-hk1"}
	mustFind(t, checkModel(m2, e, ""), "i2_frontend_reaches_self")
}

func TestInvariantI3RejectsRelayDialerOutsideFrontends(t *testing.T) {
	for _, bad := range []string{gSelfDirect, poolGroupPrefix + "main", gAI, gHQ, gProxies, ""} {
		m, e := baseModel(t)
		m.proxies[m.pidx["US-Self-Relay-us1"]].dialer = bad
		mustFind(t, checkModel(m, e, ""), "i3_relay_dialer")
	}
	m, e := baseModel(t)
	m.proxies[m.pidx["HK-Self-Direct-hk1"]].dialer = gStd
	mustFind(t, checkModel(m, e, ""), "i3_relay_dialer")
}

// Q3 ruling: dialer-proxy edges are excluded from the I-2/I-4 reach sets.
// This proves the exclusion leaves no bypass: the sensitive pool binds the
// relay node, and pointing that node's dialer at a self group or at a
// high-risk group is still refused by I-3.
func TestInvariantSensitiveRelayDialerBypassRefused(t *testing.T) {
	for _, bad := range []string{gSelfRelay, poolGroupPrefix + "ai", gAI, gHQ} {
		m, e := baseModel(t)
		if !strings.Contains(strings.Join(groupOf(m, poolGroupPrefix+"ai").proxies, ","), "US-Self-Relay-us1") {
			t.Fatal("fixture: the ai pool must bind the relay node")
		}
		m.proxies[m.pidx["US-Self-Relay-us1"]].dialer = bad
		mustFind(t, checkModel(m, e, ""), "i3_relay_dialer")
	}
}

func TestInvariantI4RejectsDirectAndMissingHead(t *testing.T) {
	m, e := baseModel(t)
	groupOf(m, gAI).proxies = []string{poolGroupPrefix + "ai", "DIRECT", "REJECT"}
	mustFind(t, checkModel(m, e, ""), "i4_sensitive_reach")
	m, e = baseModel(t)
	groupOf(m, gAI).proxies = []string{poolGroupPrefix + "ai", "REJECT"}
	mustFind(t, checkModel(m, e, ""), "i4_sensitive_shape")
	m, e = baseModel(t)
	groupOf(m, gHQ).typ = "select"
	mustFind(t, checkModel(m, e, ""), "i4_sensitive_shape")
	m, e = baseModel(t)
	g := groupOf(m, gHQ)
	g.proxies = append([]string{gStd}, g.proxies...)
	mustFind(t, checkModel(m, e, ""), "i4_sensitive_reach")
}

func TestInvariantI4RelaxedStillRejectsDirect(t *testing.T) {
	m, e := baseModel(t)
	e.sensitive[gAI] = false
	groupOf(m, gAI).proxies = []string{poolGroupPrefix + "ai", "DIRECT"}
	fs := checkModel(m, e, "")
	mustFind(t, fs, "i4_sensitive_reach")
	mustFind(t, fs, "sensitive_ai_relaxed")
}

func TestGraphLimitExceeded(t *testing.T) {
	m, e := baseModel(t)
	for i := 0; i < maxGroups; i++ {
		m.addGroup(group{name: "x" + strconv.Itoa(i), typ: "select", proxies: []string{"REJECT"}})
	}
	mustFind(t, checkModel(m, e, ""), "graph_limit")
	m, e = baseModel(t)
	for i := 0; i < maxEdges; i++ {
		g := groupOf(m, gNoMatch)
		g.proxies = append(g.proxies, "DIRECT")
	}
	mustFind(t, checkModel(m, e, ""), "graph_limit")
}

func TestGraphDepthLimitExceeded(t *testing.T) {
	m, e := baseModel(t)
	prev := "REJECT"
	for i := 0; i <= maxDepth+1; i++ {
		n := "d" + strconv.Itoa(i)
		m.addGroup(group{name: n, typ: "select", proxies: []string{prev}})
		prev = n
	}
	mustFind(t, checkModel(m, e, ""), "graph_limit")
}

func TestProviderContractMissingFilterOrLazy(t *testing.T) {
	m, e := baseModel(t)
	m.providers["sub_a"] = provider{exclude: "", lazy: true}
	mustFind(t, checkModel(m, e, ""), "provider_filter")
	m.providers["sub_a"] = provider{exclude: selfExclude, lazy: false}
	mustFind(t, checkModel(m, e, ""), "provider_lazy")
}

func TestRuleOrderViolationsRejected(t *testing.T) {
	ok := []taggedRule{{segCustom, "a"}, {segLAN, "b"}, {segFinal, "MATCH,NO-MATCH"}}
	if fs := checkRuleOrder(ok); len(fs) != 0 {
		t.Fatal(fs)
	}
	// C8 adblock before C6 domestic apps.
	bad := []taggedRule{{segAdblock, "x"}, {segDomesticApps, "y"}, {segFinal, "MATCH,NO-MATCH"}}
	mustFind(t, checkRuleOrder(bad), "rule_order")
	// MATCH not last.
	bad = []taggedRule{{segFinal, "MATCH,NO-MATCH"}, {segFinal, "MATCH,NO-MATCH"}}
	mustFind(t, checkRuleOrder(bad), "rule_final")
	m, e := baseModel(t)
	m.rules = append([]string{"MATCH,NO-MATCH"}, m.rules...)
	mustFind(t, checkModel(m, e, ""), "rule_final")
	m.rules = []string{"DOMAIN,a.example,NoSuchGroup", "MATCH,NO-MATCH"}
	mustFind(t, checkModel(m, e, ""), "rule_target")
}

func TestStaticRulesAreMonotonic(t *testing.T) {
	last := uint8(0)
	for _, r := range staticRules {
		if r.seg < last {
			t.Fatalf("static rule %q breaks C1-C10 order", r.text)
		}
		last = r.seg
	}
}
