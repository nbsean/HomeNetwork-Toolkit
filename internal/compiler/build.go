package compiler

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

// Builder of the in-memory model from a validated intent document. Every
// open policy choice is a row in tables.go; this file only expands them.

type sub struct {
	id, role, filter, ref string
	priority, health      int
}

type selfNode struct {
	id, region, mode, ref, dialer, name string
}

// plan is the intent reduced to what the compiler needs.
type plan struct {
	extra     []group
	fastPaths map[string]bool
	dnsVia    map[string]string
	media     map[string]bool
	pinned    map[string]bool
	subs      []sub
	regions   []string
	nodes     []selfNode
	pools     []map[string]any
	general   map[string]any
	sensitive map[string]any
	profile   string
	health    int
	tolerance string          // url-test tolerance ("" = urlTestTolerance)
	lgbm      bool            // v2.0.0: general.smart_lightgbm on a detected Smart core
	nameUsed  map[string]bool // v2.5.0: proxy names already taken (label naming)
}

// v1.6.0 byte budget: kept out of line (called from many sites; inlining
// copies cost several KiB of router binary).
//
//go:noinline
func asList(x any) []any {
	l, _ := x.([]any)
	return l
}

// v1.6.0 byte budget: kept out of line (called from many sites; inlining
// copies cost several KiB of router binary).
//
//go:noinline
func asMap(x any) map[string]any {
	m, _ := x.(map[string]any)
	if m == nil {
		return map[string]any{}
	}
	return m
}

// v1.6.0 byte budget: kept out of line (called from many sites; inlining
// copies cost several KiB of router binary).
//
//go:noinline
func asStr(x any) string {
	s, _ := x.(string)
	return s
}

// v1.6.0 byte budget: kept out of line (called from many sites; inlining
// copies cost several KiB of router binary).
//
//go:noinline
func asInt(x any) int {
	n, _ := x.(int)
	return n
}

func regionRow(code string) int {
	for i, r := range regionTable {
		if r.code == code {
			return i
		}
	}
	return -1
}

func newPlan(doc map[string]any) *plan {
	p := &plan{general: asMap(doc["general"]), sensitive: asMap(doc["sensitive"]), nameUsed: map[string]bool{}}
	p.dnsVia = customDNS(doc)
	if p.profile = asStr(p.general["rule_profile"]); p.profile == "" {
		p.profile = "standard"
	}
	p.health = asInt(p.general["health_interval_s"])
	if p.health == 0 {
		p.health = 300
	}
	weak := p.general["network_preset"] == "weak" // B4: weak-network preset
	if weak {
		p.health, p.tolerance = max(p.health, weakHealthFloor), weakTolerance
	}
	for _, a := range asList(doc["airports"]) {
		m := asMap(a)
		s := sub{id: asStr(m["id"]), ref: asStr(m["subscription_ref"]), role: asStr(m["role"]), filter: asStr(m["filter"]), priority: asInt(m["priority"]), health: asInt(m["health_interval_s"])}
		if s.health == 0 {
			s.health = p.health
		}
		if weak { // B1: the floor also covers a per-subscription override
			s.health = max(s.health, weakHealthFloor)
		}
		p.subs = append(p.subs, s)
	}
	sort.SliceStable(p.subs, func(i, j int) bool { return p.subs[i].priority < p.subs[j].priority })
	p.regions = planRegions(doc)
	for _, t := range activeRoutes(doc) {
		if intent.MediaRoute(asStr(t)) {
			if p.media == nil {
				p.media = map[string]bool{}
			}
			p.media[asStr(t)] = true
		}
	}
	var raw []selfNode // the id-based names are reserved before any label is applied
	for _, n := range asList(doc["self_nodes"]) {
		m := asMap(n)
		raw = append(raw, selfNode{id: asStr(m["id"]), region: asStr(m["region"]), mode: asStr(m["mode"])})
	}
	p.registerSelfFallbacks(raw)
	for _, n := range asList(doc["self_nodes"]) {
		p.nodes = append(p.nodes, p.selfNode(asMap(n)))
	}
	p.paths(doc)
	return p
}

// planRegions: the regions with self nodes or relay pins, in table order.
func planRegions(doc map[string]any) []string {
	want := map[string]bool{}
	for _, key := range []string{"front_groups", "exit_groups"} {
		for _, g := range asList(doc[key]) {
			for _, item := range asList(asMap(g)["members"]) {
				if parts := strings.Split(asStr(item), ":"); len(parts) == 3 {
					want[parts[2]] = true
				}
			}
		}
	}
	for _, policy := range asMap(asMap(doc["general"])["media_exits"]) {
		for _, item := range asList(asMap(policy)["members"]) {
			if parts := strings.Split(asStr(item), ":"); len(parts) == 3 {
				want[parts[2]] = true
			}
		}
	}
	for _, t := range activeRoutes(doc) {
		if intent.MediaRoute(asStr(t)) {
			want[strings.TrimPrefix(asStr(t), "MEDIA_")] = true
		}
	}
	for _, n := range asList(doc["self_nodes"]) {
		m := asMap(n)
		want[asStr(m["region"])] = true
		if r := asStr(asMap(m["via"])["region"]); r != "" {
			want[r] = true
		}
	}
	var out []string
	for _, r := range regionTable {
		if want[r.code] {
			out = append(out, r.code)
		}
	}
	return out
}

// regionFailover (v2.1.0) is the dialer of a {region} relay: the cross-
// subscription <R>-主备 fallback with N>=2 subscriptions, the single
// subscription's region group with N=1.
func (p *plan) regionFailover(region string) string {
	if len(p.subs) == 1 {
		return regionGroup(region, p.subs[0].id)
	}
	return regionTable[regionRow(region)].flag + " " + region + backupSuffix
}

const youtubeRegionSuffix = " · YouTube"

func mediaProbeGroup(g group) bool {
	return g.typ == "fallback" && (mediaKey(g.name) != "" || strings.HasSuffix(g.name, youtubeRegionSuffix) && regionGroupID(g.name) != "")
}

// Only an explicitly site-tested YouTube region gets its own provider
// fallback. OpenClash can turn a shared url-test into Smart; after an
// outage Smart can reject this one site even when every node passes.
// Keep shared relay, subscription and other media groups unchanged.
func youtubeRegionGroup(region, id string) string {
	return regionGroup(region, id) + youtubeRegionSuffix
}

func regionGroup(region, id string) string {
	return regionTable[regionRow(region)].flag + " " + region + "-" + id
}

// proxyLabel (v2.5.0) turns a node label into the readable part of the proxy name:
// letters, digits, '_', '-' and '.' are kept, anything else becomes '_', at most 24
// bytes. "" for an empty label (the caller then uses the node id).
func proxyLabel(label string) string {
	var b strings.Builder
	for _, r := range label {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 24 {
			break
		}
	}
	return strings.Trim(b.String(), "_")
}

// selfNodeName (v2.5.0) names the proxy after the node label the console shows
// (US-Self-Direct-ex_vr_443 instead of US-Self-Direct-nz5f63b4c69d). The
// -Self-Direct- / -Self-Relay- markers stay: the probe logging and the subscription
// exclusion regexes match on them. A label that is empty,
// equal to the id or already used falls back to the id, so names stay unique and
// unlabelled documents keep the previous names byte for byte.
// selfBase is the name prefix of a self node (region, mode).
func selfBase(region, mode string) string {
	if mode == "relay" {
		return region + "-Self-Relay-"
	}
	return region + "-Self-Direct-"
}

// registerSelfFallbacks marks every id-based name as taken before any label is
// resolved, so a label can never occupy the name another node falls back to
// (two proxies with the same name would fail the core's duplicate check).
func (p *plan) registerSelfFallbacks(nodes []selfNode) {
	for _, n := range nodes {
		p.nameUsed[selfBase(n.region, n.mode)+n.id] = true
	}
}

func (p *plan) selfNodeName(n selfNode, label string) string {
	base := selfBase(n.region, n.mode)
	if l := proxyLabel(label); l != "" && l != n.id {
		if cand := base + l; !p.nameUsed[cand] {
			p.nameUsed[cand] = true
			return cand
		}
	}
	return base + n.id
}

func (p *plan) selfNode(m map[string]any) selfNode {
	n := selfNode{id: asStr(m["id"]), region: asStr(m["region"]), mode: asStr(m["mode"]), ref: asStr(m["node_ref"])}
	label := asStr(m["label"])
	if n.mode == "relay" {
		n.name = p.selfNodeName(n, label)
		via := asMap(m["via"])
		switch {
		case via["front_group"] != nil:
			n.dialer = frontPrefix + asStr(via["front_group"])
		case via["role"] != nil && via["region"] != nil:
			n.dialer = p.roleRegion(asStr(via["role"]), asStr(via["region"]))
		case asStr(via["role"]) == "low_cost":
			n.dialer = gLow
		case asStr(via["role"]) != "":
			n.dialer = gStd
		case asStr(via["region"]) != "" && asStr(via["airport"]) == "":
			n.dialer = p.regionFailover(asStr(via["region"])) // v2.1.0
		case asStr(via["region"]) != "":
			n.dialer = regionGroup(asStr(via["region"]), asStr(via["airport"]))
		default:
			n.dialer = subGroupPrefix + asStr(via["airport"])
		}
	} else {
		n.name = p.selfNodeName(n, label)
	}
	return n
}

// build expands the plan into the structural model (no credentials).
func (p *plan) build() *model {
	m := newModel()
	// Reserve the common built-ins and known expansions once. This is
	// only a sizing hint, the checker still enforces all graph limits.
	n := 16 + len(p.media) + len(p.pools) + len(p.extra) + (1+len(p.subs))*(1+len(p.regions))
	m.groups = make([]group, 0, min(n, maxGroups))
	m.dnsVia = p.dnsVia
	for _, n := range p.nodes {
		m.addProxy(proxyNode{name: n.name, dialer: n.dialer})
	}
	for _, s := range p.subs {
		m.providers[providerPrefix+s.id] = provider{exclude: selfExclude, lazy: true, direct: true}
	}
	p.subscriptionGroups(m)
	p.frontendGroups(m)
	p.selfGroups(m)
	p.sensitiveGroups(m)
	p.businessGroups(m)
	p.addPaths(m)
	return m
}

func urlTest(name, use string) group {
	return group{name: name, typ: "url-test", use: []string{use}}
}

func (p *plan) subscriptionGroups(m *model) {
	for _, s := range p.subs {
		m.addGroup(urlTest(subGroupPrefix+s.id, providerPrefix+s.id))
		for _, r := range p.regions {
			m.addGroup(urlTest(regionGroup(r, s.id), providerPrefix+s.id))
		}
	}
	if len(p.subs) < 2 {
		return
	}
	for _, r := range p.regions {
		g := group{name: regionTable[regionRow(r)].flag + " " + r + backupSuffix, typ: "fallback"}
		for _, s := range p.subs {
			g.proxies = append(g.proxies, regionGroup(r, s.id))
		}
		m.addGroup(g)
	}
	ordered := append([]sub{}, p.subs...)
	// The schema orders roles standard, low-cost, then fallback. Keep
	// subscription priority stable within each role.
	sort.SliceStable(ordered, func(i, j int) bool {
		return slices.Index(intent.Roles, ordered[i].role) < slices.Index(intent.Roles, ordered[j].role)
	})
	g := group{name: gGlobal, typ: "fallback"}
	for _, s := range ordered {
		g.proxies = append(g.proxies, subGroupPrefix+s.id)
	}
	m.addGroup(g)
}

// frontendGroups: 🚀 标准前置 = standard subscriptions (+ global fallback
// when N>=2; the single subscription when N=1); 💰 低成本前置 = low_cost
// subscriptions, then 🚀 标准前置.
func (p *plan) frontendGroups(m *model) {
	if len(p.subs) == 0 {
		return // B2 pure self-hosted: no frontend set F at all
	}
	std, low := p.baseFronts()
	m.addGroup(std)
	m.addGroup(low)
	if names := p.strictFront(); names != nil {
		// Empty low-cost subscriptions must not silently dial directly.
		for _, name := range names[1:] {
			m.groups[m.gidx[name]].emptyFallback = "REJECT"
		}
		m.addGroup(group{name: gLowOnly, typ: "fallback", proxies: names})
	}
}

func (p *plan) baseFronts() (group, group) {
	std := group{name: gStd, typ: "fallback"}
	low := group{name: gLow, typ: "fallback"}
	for _, s := range p.subs {
		switch {
		case len(p.subs) == 1:
			std.proxies = append(std.proxies, subGroupPrefix+s.id)
		case s.role == "standard":
			std.proxies = append(std.proxies, subGroupPrefix+s.id)
		case s.role == "low_cost":
			low.proxies = append(low.proxies, subGroupPrefix+s.id)
		}
	}
	if len(p.subs) >= 2 {
		std.proxies = append(std.proxies, gGlobal)
	}
	low.proxies = append(low.proxies, gStd)
	return std, low
}

func (p *plan) nodeName(id string) string {
	for _, n := range p.nodes {
		if n.id == id {
			return n.name
		}
	}
	return ""
}

func (p *plan) selfGroups(m *model) {
	for _, pool := range p.pools {
		g := group{name: poolGroupPrefix + asStr(pool["id"]), typ: asStr(pool["strategy"])}
		if g.typ == "" {
			g.typ = "fallback"
		}
		for _, id := range asList(pool["members"]) {
			name := p.nodeName(poolMember(pool, asStr(id), p.nodes))
			g.proxies = append(g.proxies, name)
			// Check the effective variant, including an explicit pool override.
			if i, ok := m.pidx[name]; ok && p.fastPaths[m.proxies[i].dialer] {
				p.fastPaths[g.name] = true
			}
		}
		m.addGroup(g)
	}
	direct := group{name: gSelfDirect, typ: "fallback"}
	relay := group{name: gSelfRelay, typ: "fallback"}
	for _, n := range p.nodes {
		if strings.Contains(n.id, "~") {
			continue
		}
		if n.mode == "relay" {
			relay.proxies = append(relay.proxies, n.name)
		} else {
			direct.proxies = append(direct.proxies, n.name)
		}
	}
	direct.proxies = append(direct.proxies, "REJECT")
	relay.proxies = append(relay.proxies, "REJECT")
	m.addGroup(direct)
	m.addGroup(relay)
}

// Mihomo returns the first entry when no member passes its health check.
// Keep exactly one REJECT at the head of a guarded group. A final
// REJECT adds nothing: failed health checks already select the head.
func (p *plan) sensitiveGroups(m *model) {
	for _, s := range sensitiveTable {
		cfg := asMap(p.sensitive[s.key])
		g := group{name: s.group, typ: "fallback"}
		tail := ""
		if cfg["fail_closed"] == false && asStr(cfg["fallback"]) == "PROXY" {
			tail = gProxies
		} else {
			g.proxies = append(g.proxies, "REJECT")
		}
		for _, id := range asList(cfg["pools"]) {
			g.proxies = append(g.proxies, poolGroupPrefix+asStr(id))
		}
		if tail != "" {
			g.proxies = append(g.proxies, tail)
		}
		m.addGroup(g)
	}
}

// landingGroups: Proxies = [default landing pool] + the subscription
// upstream (🌐 全局FALLBACK, or the single ✈️ S-<id>); with 0 upstream subscriptions (B2
// pure self-hosted, intent requires default_landing_pool) it is the pool
// only.
func (p *plan) landingGroups() (group, group) {
	proxies := group{name: gProxies, typ: "fallback"}
	if id := asStr(p.general["default_landing_pool"]); id != "" {
		proxies.proxies = append(proxies.proxies, poolGroupPrefix+id)
	}
	switch len(p.subs) {
	case 0:
	case 1:
		proxies.proxies = append(proxies.proxies, subGroupPrefix+p.subs[0].id)
	default:
		proxies.proxies = append(proxies.proxies, gGlobal)
	}
	cost := group{name: gCost, typ: "fallback"}
	if id := asStr(p.general["low_cost_pool"]); id != "" {
		cost.proxies = append(cost.proxies, poolGroupPrefix+id)
	}
	cost.proxies = append(cost.proxies, gProxies)
	return proxies, cost
}

func (p *plan) businessGroups(m *model) {
	proxies, cost := p.landingGroups()
	m.addGroup(proxies)
	m.addGroup(cost)
	sel := func(name string, members ...string) { m.addGroup(group{name: name, typ: "select", proxies: members}) }
	sel(gDirect1st, "DIRECT", gProxies)
	if p.profile != "minimal" {
		for _, name := range []string{gNetflix, gYouTube, gStream} {
			cfg := asMap(asMap(p.general["media_exits"])[mediaKey(name)])
			if len(cfg) == 0 {
				sel(name, gProxies, gCost)
				continue
			}
			m.addGroup(p.pathGroup(m, name, cfg))
		}
		for _, r := range p.regions {
			key := "MEDIA_" + r
			if p.media[key] && len(p.subs) > 0 {
				m.addGroup(group{name: targetGroup(key), typ: "fallback", proxies: []string{p.regionFailover(r), gStream}})
			}
		}
	}
	sel(gChina, "DIRECT", gProxies)
	sel(gNoMatch, gProxies, "DIRECT")
	m.addGroup(group{name: gDownload, typ: "fallback", proxies: []string{gProxies, "DIRECT"}})
}

func mediaKey(name string) string {
	switch name {
	case gNetflix:
		return "netflix"
	case gYouTube:
		return "youtube"
	case gStream:
		return "stream"
	}
	return ""
}

// DefaultEgress is the configured member list of Proxies for a valid v4
// intent (B2 failure attribution when the controller cannot be read).
func DefaultEgress(doc map[string]any) []string {
	m := newPlan(doc).build()
	return m.groups[m.gidx[gProxies]].proxies
}

// expectOf derives the I-4 expectation from the plan.
func (p *plan) expectOf() expect {
	e := expect{strictFront: p.strictFront(), dnsVia: p.dnsVia, sensitive: map[string]bool{}}
	if len(p.extra) > 0 {
		e.paths = map[string][]string{}
		e.dialers = map[string]string{}
		for _, g := range p.extra {
			e.paths[g.name] = g.proxies
		}
		for _, n := range p.nodes {
			if firstHop(n.dialer) {
				e.dialers[n.name] = n.dialer
			}
		}
	}
	for _, s := range sensitiveTable {
		e.sensitive[s.group] = asMap(p.sensitive[s.key])["fail_closed"] != false
	}
	return e
}

// ruleFields reads the positional fields of a flat Mihomo rule without
// allocating a split slice. Keep the payload for two-field MATCH rules.
// Flags such as no-resolve are outside the target field.
func ruleFields(line string) (kind, payload, target string, hasTarget bool) {
	kind, tail, _ := strings.Cut(line, ",")
	payload, tail, hasTarget = strings.Cut(tail, ",")
	target, _, _ = strings.Cut(tail, ",")
	return
}

func ruleSetRef(line string) (name, target string, ok bool) {
	if !strings.HasPrefix(line, "RULE-SET,") {
		return "", "", false
	}
	_, name, target, ok = ruleFields(line)
	return
}

// rules emits C1..C10 with their segment tags. personal is the C4 domain
// list (already resolved from the vault, "" when none). quicReject is
// always first.
func (p *plan) rules(doc map[string]any, personal string) []taggedRule {
	out := []taggedRule{{segCustom, quicReject}, {segCustom, innerDownload}}
	add := func(seg uint8, s string) { out = append(out, taggedRule{seg, s}) }
	var late []string // v2.1.0: custom rules placed after C3-C6 (C8 slot)
	for _, r := range asList(doc["custom_rules"]) {
		m := asMap(r)
		switch {
		case m["disabled"] == true:
		case m["late"] == true:
			late = append(late, customRule(m))
		default:
			add(segCustom, customRule(m))
		}
	}
	for _, t := range asList(doc["tunnels"]) {
		for _, c := range asList(asMap(t)["cidrs"]) {
			typ := "IP-CIDR"
			if strings.Contains(asStr(c), ":") {
				typ = "IP-CIDR6"
			}
			add(segTunnel, typ+","+asStr(c)+",DIRECT,no-resolve")
		}
	}
	prof := profileTable[p.profile]
	routes := activeRoutes(doc)
	off := asMap(p.general["disabled_rules"])
	var extra []string
	for service := range routes {
		if _, builtin := ruleProviders.lookup(service + "_domain"); !builtin && intent.KnownService(service) {
			extra = append(extra, service)
		}
	}
	// More specific providers must win even if the parent sorts first.
	// Alphabet also contains built-in Google and YouTube, so it belongs
	// immediately after Google in the general tier.
	sort.SliceStable(extra, func(i, j int) bool {
		a, b := intent.ServiceRank(extra[i]), intent.ServiceRank(extra[j])
		return a < b || a == b && extra[i] < extra[j]
	})
	for _, r := range staticRules {
		if r.seg == segPersonal || prof.skipSeg&(1<<r.seg) != 0 || prof.skipFlags&r.flags != 0 {
			continue
		}
		if r.seg > segPersonal && personal != "" {
			for _, d := range strings.Split(personal, "\n") {
				add(segPersonal, personalRule(d))
			}
			personal = ""
		}
		// Explicit subservices precede broad application matches and follow
		// personal and domestic-sensitive exceptions.
		if r.seg >= segDomesticApps && len(extra) > 0 {
			for _, service := range extra {
				if service == "alphabet" {
					continue
				}
				add(segDomesticApps, "RULE-SET,"+service+"_domain,"+resolveRuleTarget(asStr(routes[service])))
			}
			extra = nil
		}
		if r.seg >= segAdblock && late != nil {
			for _, s := range late {
				add(segAdblock, s)
			}
			late = nil
		}
		line := r.text
		if len(routes) != 0 {
			if rest, ok := strings.CutPrefix(line, "RULE-SET,"); ok {
				provider, tail, _ := strings.Cut(rest, ",")
				service := strings.TrimSuffix(provider, "_domain")
				if provider == "telegram_ip" {
					service = "telegram"
				}
				if target := asStr(routes[service]); target != "" {
					_, flags, suffix := strings.Cut(tail, ",")
					line = "RULE-SET," + provider + "," + resolveRuleTarget(target)
					if suffix {
						line += "," + flags
					}
				}
			}
		}
		// Keep the Alphabet insertion point even when Google itself is off.
		id := serviceID(line)
		disabled := len(off) > 0 && (off[id] == true || id == "ads" && off["@ads"] == true || r.seg == segDomesticApps && id == "" && off["@domestic"] == true)
		if !disabled {
			add(r.seg, line)
		}
		if strings.HasPrefix(line, "RULE-SET,google_domain,") && asStr(routes["alphabet"]) != "" {
			add(r.seg, "RULE-SET,alphabet_domain,"+resolveRuleTarget(asStr(routes["alphabet"])))
		}
	}
	p.pinned = map[string]bool{}
	if p.general["layered_rules"] == true {
		out = layerRules(out, doc, routes)
	}
	return compactServices(out, routes, p.pinned)
}

func providerSource(name string) ([2]string, bool) {
	if src, ok := sukka.lookup(name); ok {
		return src, true
	}
	if name == "steam_cn" {
		return [2]string{"domain", "geosite/steam@cn"}, true
	}
	if src, ok := ruleProviders.lookup(name); ok {
		return src, true
	}
	if service, ok := strings.CutSuffix(name, "_domain"); ok && intent.KnownService(service) {
		return [2]string{"domain", "geosite/" + service}, true
	}
	return [2]string{}, false
}

func personalRule(d string) string {
	if s, ok := strings.CutPrefix(d, "+."); ok {
		return "DOMAIN-SUFFIX," + s + ",DIRECT"
	}
	return "DOMAIN," + d + ",DIRECT"
}

func resolveRuleTarget(t string) string {
	if id, ok := strings.CutPrefix(t, "exit:"); ok {
		return exitPrefix + id
	}
	target := targetGroup(t)
	if target == "" {
		target = poolGroupPrefix + strings.TrimPrefix(t, "pool:")
	}
	return target
}

func customRule(r map[string]any) string {
	target := resolveRuleTarget(asStr(r["target"]))
	value := asStr(r["value"])
	if asStr(r["type"]) == "RULE-SET" {
		value = customSetPrefix + value // v1.6.0 PR C
	}
	s := asStr(r["type"]) + "," + value + "," + target
	if r["no_resolve"] == true {
		s += ",no-resolve"
	}
	return s
}

func itoa(n int) string { return strconv.Itoa(n) }

// fakeIPFilters collects tunnels[].fake_ip_filter in document order.
func fakeIPFilters(doc map[string]any) []string {
	var out []string
	for _, t := range asList(doc["tunnels"]) {
		for _, d := range asList(asMap(t)["fake_ip_filter"]) {
			out = append(out, asStr(d))
		}
	}
	return out
}

// regionsMatchIntent guards the table against drift from intent.Regions.
func regionsMatchIntent() bool {
	if len(regionTable) != len(intent.Regions) {
		return false
	}
	for i, r := range regionTable {
		if intent.Regions[i] != r.code {
			return false
		}
	}
	return true
}
