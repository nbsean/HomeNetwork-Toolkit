package compiler

import (
	"slices"
	"strings"
)

// The policy graph and the invariants I-1..I-4 plus the graph limits, the
// provider contract and the rule order. One checker serves both the
// in-memory model built by the compiler and the model re-read from the
// generated text (I-5), so the two checks can never diverge.

// Graph hard limits.
const (
	maxGroups   = 64
	maxVertices = 512
	maxEdges    = 4096
	maxDepth    = 32
)

// Finding severities.
const (
	sevFail = "fail"
	sevWarn = "warn"
	sevInfo = "info"
)

// Finding is one audit / compile result. It never carries a value: only a
// closed code, a severity and a structural path.
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Path     string `json:"path"`
}

type group struct {
	name, typ                          string
	proxies                            []string
	use                                []string
	includeAll                         bool
	emptyFallback                      string
	probeURL, expectedStatus, interval string
	filter                             string
}

// proxyNode: tlsBypass is set by the re-parse only (v1.3 B2 audit rule
// tls_bypass): skip-cert-verify true, or a ws / xhttp vless proxy whose
// tls is not true (the compiler never emits either).
type proxyNode struct {
	name, dialer string
	tlsBypass    bool
}

type provider struct {
	exclude string
	lazy    bool
	direct  bool // v1.6.0: the subscription is fetched DIRECT (proxy: DIRECT)
}

// model is the structural view of one v4 config: no credential ever lives
// here (proxies keep only name and dialer-proxy).
type model struct {
	dnsVia    map[string]string
	groups    []group
	gidx      map[string]int
	proxies   []proxyNode
	pidx      map[string]int
	providers map[string]provider
	rules     []string
	topIncl   bool // include-all* seen outside proxy-groups
	listeners []listenerModel
	subRules  map[string][]string
	inlineDNS map[string][]string
	ruleSets  map[string]string // rule-provider name -> behavior
	// Validated intent specs are shared by the DNS builder and renderer.
	// The independent re-read still obtains ruleSets from emitted YAML.
	customSets map[string]customSet
	dns        dnsModel
}

func newModel() *model {
	return &model{gidx: map[string]int{}, pidx: map[string]int{}, providers: map[string]provider{}}
}

func (m *model) addGroup(g group) {
	m.gidx[g.name] = len(m.groups)
	m.groups = append(m.groups, g)
}

func (m *model) addProxy(p proxyNode) {
	m.pidx[p.name] = len(m.proxies)
	m.proxies = append(m.proxies, p)
}

// expect is what the intent demands of the sensitive groups.
type expect struct {
	paths       map[string][]string
	dialers     map[string]string
	strictFront []string
	dnsVia      map[string]string
	sensitive   map[string]bool // group name -> fail_closed
}

// isFrontend reports membership of the frontend set F: the relay
// frontends, the global fallback and every pure subscription group.
func isFrontend(name string) bool {
	if name == gStd || name == gLow || name == gLowOnly || name == gGlobal || strings.HasPrefix(name, subGroupPrefix) || strings.HasSuffix(name, backupSuffix) {
		return true
	}
	return regionGroupID(name) != ""
}

// regionGroupID returns <id> of "<FLAG> <REGION>-<id>", else "".
func regionGroupID(name string) string {
	for _, r := range regionTable {
		if id, ok := strings.CutPrefix(name, r.flag+" "+r.code+"-"); ok && id != "主备" {
			return id
		}
	}
	return ""
}

func isSelfGroup(name string) bool { return strings.HasPrefix(name, selfGroupPrefix) }

func (m *model) isSelf(name string) bool {
	_, isProxy := m.pidx[name]
	return isProxy || isSelfGroup(name)
}

// Transport is checked separately: a dialer must be in F or be an
// explicitly declared first hop whose self-hosted members have no dialer.
// The edge list is borrowed. Traversals that mutate it must copy first.
func (m *model) selectEdges(name string) []string {
	i, ok := m.gidx[name]
	if !ok {
		return nil
	}
	g := m.groups[i]
	if len(g.use) == 0 {
		return g.proxies
	}
	out := append([]string{}, g.proxies...)
	for _, u := range g.use {
		out = append(out, "provider:"+u)
	}
	return out
}

// allEdges adds the dialer-proxy edge of a proxy (I-1 cycle check).
func (m *model) allEdges(name string) []string {
	if i, ok := m.pidx[name]; ok && m.proxies[i].dialer != "" {
		return []string{m.proxies[i].dialer}
	}
	return m.selectEdges(name)
}

// reach is the set reachable from start over routing edges (iterative).
func (m *model) reach(start string) map[string]bool {
	seen := map[string]bool{}
	stack := slices.Clone(m.selectEdges(start))
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[n] {
			continue
		}
		seen[n] = true
		stack = append(stack, m.selectEdges(n)...)
	}
	return seen
}

type checker struct {
	m    *model
	exp  expect
	out  []Finding
	pfx  string
	seen map[string]bool
}

// Kept out of line: inlining into ~15 call sites adds ~24 KB, and a call is negligible on compile/check paths.
//
//go:noinline
func (c *checker) add(code, sev, path string) {
	key := code + "\x00" + path
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	c.out = append(c.out, Finding{Code: code, Severity: sev, Path: c.pfx + path})
}

// checkModel runs every structural check and returns the findings.
func checkModel(m *model, exp expect, pfx string) []Finding {
	c := &checker{m: m, exp: exp, pfx: pfx, seen: map[string]bool{}}
	if !c.limits() {
		return c.out
	}
	c.references()
	c.acyclic()
	c.frontends()
	c.paths()
	c.relays()
	c.sensitive()
	c.providers()
	c.ruleTargets()
	c.inboundChecks()
	c.dnsChecks()
	c.relaySPOF()
	return c.out
}

func (c *checker) limits() bool {
	m := c.m
	edges := 0
	for _, g := range m.groups {
		edges += len(g.proxies) + len(g.use)
	}
	for _, p := range m.proxies {
		if p.dialer != "" {
			edges++
		}
	}
	verts := len(m.groups) + len(m.proxies) + len(m.providers) + 2
	if len(m.groups) > maxGroups || verts > maxVertices || edges > maxEdges {
		c.add("graph_limit", sevFail, "graph")
		return false
	}
	return true
}

func (c *checker) known(name string) bool {
	_, g := c.m.gidx[name]
	_, p := c.m.pidx[name]
	return g || p || name == "DIRECT" || name == "REJECT"
}

func (c *checker) references() {
	m := c.m
	if m.topIncl {
		c.add("i1_include_all", sevFail, "config")
	}
	for _, g := range m.groups {
		if g.includeAll {
			c.add("i1_include_all", sevFail, "groups."+g.name)
		}
		for _, x := range g.proxies {
			if !c.known(x) {
				c.add("ref_unknown", sevFail, "groups."+g.name)
			}
		}
		for _, u := range g.use {
			if _, ok := m.providers[u]; !ok {
				c.add("ref_unknown", sevFail, "groups."+g.name)
			}
		}
	}
	for _, p := range m.proxies {
		if _, ok := m.gidx[p.dialer]; p.dialer != "" && !ok {
			c.add("ref_unknown", sevFail, "proxies."+p.name)
		}
		if p.tlsBypass {
			c.add("tls_bypass", sevFail, "proxies."+p.name)
		}
	}
}

// acyclic is the iterative three-colour DFS over every edge (dialer-proxy
// included). It also bounds the longest path by maxDepth.
func (c *checker) acyclic() {
	const white, grey, black = 0, 1, 2
	count := len(c.m.groups) + len(c.m.proxies)
	color := make(map[string]int, count)
	depth := make(map[string]int, count)
	type frame struct {
		n     string
		edges []string
		next  int
	}
	roots := make([]string, 0, count)
	for _, g := range c.m.groups {
		roots = append(roots, g.name)
	}
	for _, p := range c.m.proxies {
		roots = append(roots, p.name)
	}
	for _, r := range roots {
		if color[r] != white {
			continue
		}
		stack := []frame{{r, c.m.allEdges(r), 0}}
		color[r] = grey
		for len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.next == len(top.edges) {
				color[top.n] = black
				d := 0
				for _, x := range top.edges {
					if depth[x]+1 > d {
						d = depth[x] + 1
					}
				}
				depth[top.n] = d
				if d > maxDepth {
					c.add("graph_limit", sevFail, "depth")
				}
				stack = stack[:len(stack)-1]
				continue
			}
			x := top.edges[top.next]
			top.next++
			switch color[x] {
			case grey:
				c.add("i1_cycle", sevFail, "groups."+top.n)
			case white:
				color[x] = grey
				stack = append(stack, frame{x, c.m.allEdges(x), 0})
			}
		}
	}
}

// frontends is I-2: nothing reachable from F may be a self node, a self
// group or a self provider.
func (c *checker) frontends() {
	if want := c.exp.strictFront; want != nil {
		i, ok := c.m.gidx[gLowOnly]
		if !ok || len(want) < 2 || c.m.groups[i].typ != "fallback" || len(c.m.groups[i].use) != 0 || !slices.Equal(c.m.groups[i].proxies, want) {
			c.add("i2_strict_front", sevFail, "groups."+gLowOnly)
		}
		for _, name := range want[1:] {
			i, ok := c.m.gidx[name]
			if !ok {
				c.add("i2_strict_front", sevFail, "groups."+name)
				continue
			}
			g := c.m.groups[i]
			if len(g.proxies) != 0 || len(g.use) != 1 || g.use[0] != providerPrefix+strings.TrimPrefix(name, subGroupPrefix) || g.emptyFallback != "REJECT" {
				c.add("i2_strict_front", sevFail, "groups."+name)
			}
		}
	}
	for _, g := range c.m.groups {
		if !isFrontend(g.name) {
			continue
		}
		for x := range c.m.reach(g.name) {
			if customPath(x) || c.m.isSelf(x) || strings.HasPrefix(x, "provider:self") {
				c.add("i2_frontend_reaches_self", sevFail, "groups."+g.name)
			}
		}
	}
}

// I-3: a direct node has no dialer. Relay dialers are constrained by paths and I-2.
func (c *checker) relays() {
	for _, p := range c.m.proxies {
		relay := strings.Contains(p.name, "-Self-Relay-")
		switch {
		case strings.HasSuffix(p.name, "~low_cost_only") && p.dialer != gLowOnly:
			c.add("i3_relay_dialer", sevFail, "proxies."+p.name)
		case relay && (p.dialer == "" || (!isFrontend(p.dialer) && !firstHop(p.dialer))):
			c.add("i3_relay_dialer", sevFail, "proxies."+p.name)
		case !relay && p.dialer != "":
			c.add("i3_relay_dialer", sevFail, "proxies."+p.name)
		}
	}
}

// sensitive is I-4.
func (c *checker) sensitive() {
	for name, failClosed := range c.exp.sensitive {
		i, ok := c.m.gidx[name]
		if !ok {
			c.add("i4_sensitive_shape", sevFail, "groups."+name)
			continue
		}
		g := c.m.groups[i]
		r := c.m.reach(name)
		if r["DIRECT"] {
			c.add("i4_sensitive_reach", sevFail, "groups."+name)
		}
		if !failClosed {
			c.add("sensitive_"+sensitiveKey(name)+"_relaxed", sevWarn, "groups."+name)
			continue
		}
		if g.typ != "fallback" || len(g.proxies) == 0 || g.proxies[0] != "REJECT" || slices.Contains(g.proxies[1:], "REJECT") {
			c.add("i4_sensitive_shape", sevFail, "groups."+name)
		}
		for x := range r {
			if x != "REJECT" && !c.m.isSelf(x) {
				c.add("i4_sensitive_reach", sevFail, "groups."+name)
			}
		}
	}
}

// relaySPOF is the B3 relay_spof warning (never a fail; apply stays
// possible after the LuCI warn acknowledgement).
//
// A relay node is pinned to subscription A when every provider its dialer-proxy
// group reaches is the one provider sub_A (✈️ S-A, a region group of A, or
// 🚀 标准前置 with a single subscription); a dialer reaching two or more subscriptions
// is redundant and pins nothing. A group G hinges on A when the egress
// leaves reachable from G include a relay pinned to A and every leaf is
// bound to A: a relay pinned to A, or provider sub_A itself. Any other
// leaf is an independent escape (DIRECT, a direct self node, an unpinned
// relay or a relay pinned elsewhere, another subscription's provider).
//
// One finding "groups.✈️ S-A" is raised when (a) the default landing pool
// (Proxies' first member) hinges on A, or (b) more than half of the
// businessTable groups present in the model hinge on A. In (a) the Proxies
// upstream is not an escape: it only takes over once the whole pool is
// down, i.e. the self-hosted landing has already failed with the front.
// Sensitive groups are never counted, named or relaxed: they stay
// fail-closed whatever this finding says.
func (c *checker) relaySPOF() {
	m := c.m
	pin := map[string]string{}
	for _, p := range m.proxies {
		one, n := "", 0
		for x := range m.reach(p.dialer) {
			if strings.HasPrefix(x, "provider:") {
				one, n = x, n+1
			}
		}
		if n == 1 {
			pin[p.name] = one
		}
	}
	if len(pin) == 0 {
		return
	}
	hinge := func(g string) string {
		a, relay := "", false
		for x := range m.reach(g) {
			_, node := m.pidx[x]
			k := pin[x]
			switch {
			case k != "":
				relay = true
			case node || x == "DIRECT":
				return ""
			case strings.HasPrefix(x, "provider:"):
				k = x
			default:
				continue // groups, REJECT
			}
			if a != "" && a != k {
				return ""
			}
			a = k
		}
		if !relay {
			return ""
		}
		return a
	}
	var hit []string
	if i, ok := m.gidx[gProxies]; ok && len(m.groups[i].proxies) > 0 && strings.HasPrefix(m.groups[i].proxies[0], poolGroupPrefix) {
		hit = append(hit, hinge(m.groups[i].proxies[0]))
	}
	count, n := map[string]int{}, 0
	for _, b := range businessTable {
		if _, ok := m.gidx[b]; ok {
			n++
			count[hinge(b)]++
		}
	}
	// Map order does not matter: a strict majority (2k > n) has at most one
	// winner, and add() dedups an upstream subscription already hit through (a).
	for a, k := range count {
		if 2*k > n {
			hit = append(hit, a)
		}
	}
	for _, a := range hit {
		if a != "" {
			c.add("relay_spof", sevWarn, "groups."+subGroupPrefix+strings.TrimPrefix(a, "provider:"+providerPrefix))
		}
	}
}

func sensitiveKey(group string) string {
	for _, s := range sensitiveTable {
		if s.group == group {
			return s.key
		}
	}
	return "unknown"
}

func (c *checker) providers() {
	for name, p := range c.m.providers {
		if !strings.HasPrefix(name, providerPrefix) || !strings.Contains(p.exclude, selfExclude) {
			c.add("provider_filter", sevFail, "providers."+name)
		}
		if !p.lazy {
			c.add("provider_lazy", sevFail, "providers."+name)
		}
		if !p.direct { // v1.6.0: never fetch a subscription through the rules
			c.add("provider_direct", sevFail, "providers."+name)
		}
	}
}

// ruleTargets: exactly one MATCH, last; every target names a known policy.
func (c *checker) ruleTargets() {
	rules := c.m.rules
	for i, r := range rules {
		if f, _, _ := strings.Cut(r, ","); (f == "MATCH") != (i == len(rules)-1) {
			c.add("rule_final", sevFail, "rules")
		}
		if !c.known(ruleTarget(r)) {
			c.add("rule_target", sevFail, "rules")
		}
	}
	if len(rules) == 0 {
		c.add("rule_final", sevFail, "rules")
	}
}

// taggedRule is one emitted rule with its segment.
type taggedRule struct {
	seg  uint8
	text string
}

// checkRuleOrder: segments are monotonically non-decreasing, C10 holds the
// single last MATCH, and C8 (adblock) follows C3/C5/C6.
func checkRuleOrder(rules []taggedRule) []Finding {
	var out []Finding
	last := uint8(0)
	for i, r := range rules {
		rank := r.seg
		if rules[0].seg == segSystem {
			rank = layerRank[r.seg]
		}
		if rank < last || rank == 0 || rank > segCount && rules[0].seg != segSystem {
			out = append(out, Finding{"rule_order", sevFail, "rules." + segName(r.seg)})
			break
		}
		last = rank
		if (r.seg == segFinal) != (i == len(rules)-1) {
			out = append(out, Finding{"rule_final", sevFail, "rules.final"})
			break
		}
	}
	return out
}

func segName(s uint8) string {
	if k := layerStats[s]; k != 0 {
		s = k
	}
	if int(s) < len(segNames) && s > 0 {
		return segNames[s]
	}
	return "unknown"
}

func hasFail(fs []Finding) bool {
	for _, f := range fs {
		if f.Severity == sevFail {
			return true
		}
	}
	return false
}
