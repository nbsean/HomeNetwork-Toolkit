// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"context"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

// A simulation has only a destination, not an application, protocol,
// external DNS answer or credentials. Do not treat it as a live hit.
type RouteReview struct {
	query   string
	hints   map[string]hint
	Partial bool   `json:"partial"`
	Kind    string `json:"kind,omitempty"`
	Index   int    `json:"index,omitempty"`
	Service string `json:"service,omitempty"`
	Target  string `json:"target,omitempty"`
	DNS     string `json:"dns,omitempty"`
}

// A lookup remembers only the result for this one destination, never a
// second copy of the rule cache. Live rules cannot supply cache filenames.
type hint struct {
	hit, partial bool
	service      string
}

// ReviewCache binds user-defined file names to the applied source, not just
// the reusable rule ID. An unavailable cache is reported as partial.
func ReviewCache(doc, applied map[string]any, read CacheReader) CacheReader {
	if len(asList(doc["rule_sets"])) == 0 {
		return read
	}
	saved, draft := customSetSpecs(applied), customSetSpecs(doc)
	return func(file string) []byte {
		if strings.HasPrefix(file, customSetPrefix) {
			name, _, _ := strings.Cut(file, ".")
			a, ok := saved[name]
			d, exists := draft[name]
			if !ok || !exists || a.behavior != d.behavior || a.format != d.format || a.url != d.url || a.ref != d.ref {
				return nil
			}
		}
		return read(file)
	}
}

func CompareRoutes(ctx context.Context, doc map[string]any, q string, low bool, read CacheReader, sites GeoStream, observed []ObservedRule, idx ReviewIndex) (RouteReview, *RouteReview) {
	r := RouteReview{query: q, hints: map[string]hint{}}
	var active *RouteReview
	inspect(ctx, doc, low, read, &r, sites)
	if len(observed) > 0 && len(observed) <= 8192 && ctx.Err() == nil {
		rows := make([]inspectionRow, 0, len(observed))
		for i, x := range observed {
			if x.Extra.Disabled {
				continue
			}
			kind := strings.ToUpper(x.Type)
			// Ignore only the fixed UDP/443 and internal-download prelude for
			// this ordinary client lookup. Unknown predicates make it partial.
			if (i == 0 && kind == "AND" && x.Proxy == "REJECT" && x.Payload == "((NETWORK,UDP),(DST-PORT,443))") || (i == 1 && kind == "INTYPE" && strings.EqualFold(x.Payload, "INNER")) {
				continue
			}
			switch kind {
			case "DOMAINSUFFIX":
				kind = "DOMAIN-SUFFIX"
			case "DOMAINKEYWORD":
				kind = "DOMAIN-KEYWORD"
			case "IPCIDR", "IPCIDR6":
				kind = "IP-CIDR"
			case "RULESET":
				kind = "RULE-SET"
			case "DOMAIN", "GEOSITE", "MATCH":
			default:
				kind = "?"
			}
			if strings.ContainsAny(x.Payload, ",\r\n") {
				kind = "?"
			}
			rows = append(rows, inspectionRow{text: kind + "," + x.Payload, target: x.Proxy})
		}
		a := &RouteReview{query: q, hints: r.hints}
		a.lookup(ctx, nil, rows, nil, false)
		if strings.HasPrefix(a.Target, "pool:") && idx.Pools[poolGroupPrefix+strings.TrimPrefix(a.Target, "pool:")] == "" {
			a.Target = ""
		}
		if a.Kind != "" {
			active = a
		}
	}
	r.hints = nil
	if active != nil {
		active.hints = nil
	}
	return r, active
}

func ReviewRoute(ctx context.Context, doc map[string]any, q string, low bool, read CacheReader) RouteReview {
	r := RouteReview{query: q}
	inspect(ctx, doc, low, read, &r, nil)
	return r
}
func (q *RouteReview) lookup(ctx context.Context, doc map[string]any, rows []inspectionRow, load func(*inspectionRow), partial bool) {
	addr, err := netip.ParseAddr(q.query)
	ip := err == nil
	q.Partial = partial
	for i := range rows {
		if ctx.Err() != nil {
			q.Partial = true
			return
		}
		r := &rows[i]
		kind, payload, _, _ := ruleFields(r.text)
		if len(kind) == len(r.text) {
			q.Partial = true
			continue
		}
		found := false
		switch kind {
		case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD":
			if ip {
				continue
			}
			d := strings.ToLower(payload)
			found = q.query == d || kind == "DOMAIN-SUFFIX" && childDomain(q.query, d) || kind == "DOMAIN-KEYWORD" && strings.Contains(q.query, d)
		case "IP-CIDR", "IP-CIDR6":
			if !ip {
				if !strings.HasSuffix(r.text, ",no-resolve") {
					q.Partial = true
				}
				continue
			}
			prefix, e := netip.ParsePrefix(payload)
			found = e == nil && prefix.Contains(addr)
		case "GEOSITE", "RULE-SET":
			if ip {
				if kind == "RULE-SET" {
					if spec, ok := providerSource(payload); !ok || spec[0] != "domain" {
						q.Partial = true
					}
				}
				continue
			}
			if h, ok := q.hints[kind+","+payload]; ok || load == nil {
				q.Partial = q.Partial || !ok || h.partial
				found = h.hit
				r.service = h.service
				break
			}
			if kind == "RULE-SET" {
				if spec, ok := providerSource(payload); ok && spec[0] != "domain" && strings.HasSuffix(r.text, ",no-resolve") {
					continue
				}
			}
			load(r)
			found = r.hit
			incomplete := r.opaque || !r.queried && len(r.domains) == 0
			q.Partial = q.Partial || incomplete
			for _, m := range r.domains {
				if m.kind == 'f' && m.v == q.query || m.kind == 's' && (m.v == q.query || childDomain(q.query, m.v)) || m.kind == 'k' && strings.Contains(q.query, m.v) {
					found = true
					break
				}
			}
			if q.hints != nil {
				q.hints[kind+","+payload] = hint{found, incomplete, r.service}
			}
			r.domains = nil
		case "MATCH":
			found = true
		default:
			q.Partial = true
			continue
		}
		if !found {
			continue
		}
		q.Kind = kind
		q.Index = r.id
		q.Target = inspectTarget(r.target)
		if r.target == gNoMatch {
			q.Target = gNoMatch
		}
		if intent.KnownService(r.service) {
			q.Service = r.service
		}
		if doc != nil && !ip && (kind == "DOMAIN" || kind == "DOMAIN-SUFFIX") && asMap(doc["general"])["layered_rules"] == true && r.target != "REJECT" {
			q.DNS = q.Target
			if via := customDNS(doc)[r.text]; via != "" {
				q.DNS = inspectTarget(via)
			} else if dnsDirectFirst(r.target) {
				q.DNS = "DIRECT"
			}
		}
		if doc != nil && !ip && kind == "RULE-SET" {
			m := model{dnsVia: customDNS(doc), customSets: customSetSpecs(doc)}
			m.setRules(newPlan(doc).rules(doc, ""), len(activeRoutes(doc)) > 0)
			for _, d := range m.dns.policy {
				if !strings.HasPrefix(d.key, "rule-set:") || !strings.Contains(","+strings.TrimPrefix(d.key, "rule-set:")+",", ","+payload+",") || len(d.vals) == 0 {
					continue
				}
				if _, via, ok := strings.Cut(d.vals[0], "#"); ok {
					q.DNS = inspectTarget(via)
				} else {
					q.DNS = "DIRECT"
				}
				break
			}
		}
		return
	}
	q.Partial = true
}

// RegionFilters shares exactly the compiler's subscription matchers. Build
// them only for subscription reads, never at process startup.
func RegionFilters() map[string]*regexp.Regexp {
	filters := make(map[string]*regexp.Regexp, len(regionTable))
	for _, r := range regionTable {
		filters[r.code] = regexp.MustCompile(r.filter)
	}
	return filters
}

// ReviewIndex translates only validated names. It contains no credentials,
// raw endpoints or controller data and is never serialized.
type ReviewIndex struct {
	FastFronts, FrontPools map[string][]string
	// Only opt-in named exit IDs. This does not change the group's
	// emitted health schedule or authorize a new probe endpoint.
	FastExits []string
	// Dependency evidence for confirmed service outages only. This map
	// never arms front monitoring or changes the core's probe schedule.
	RecoveryFronts map[string][]string
	// Ordered fallback parents of a shared landing. The live chain, never
	// a domain list, identifies the route. No selector or front is a parent.
	FlowParents                   map[string][]string
	Weak                          bool
	Paths                         map[string]map[string]string
	Nodes, Fronts, Pools, Targets map[string]string
	Subscriptions                 map[string]string
	Members                       map[string][]string
	Variants                      map[string]map[string]string
}

func IndexForReview(doc map[string]any) ReviewIndex {
	return indexForReview(doc, false)
}

// IndexForDNSReview retains the declared order even for a named exit
// without fast recovery. This index is only used by a manual DNS lookup.
func IndexForDNSReview(doc map[string]any) ReviewIndex {
	return indexForReview(doc, true)
}

func indexForReview(doc map[string]any, dns bool) ReviewIndex {
	p := newPlan(doc)
	x := ReviewIndex{Weak: p.general["network_preset"] == "weak", Nodes: map[string]string{}, Fronts: map[string]string{}, Pools: map[string]string{}, Targets: map[string]string{}, Subscriptions: map[string]string{}, Members: map[string][]string{}, Variants: map[string]map[string]string{}}
	yt := asMap(asMap(p.general["media_exits"])["youtube"])
	if yt["service_probe"] == true {
		for _, item := range asList(yt["members"]) {
			ref := asStr(item)
			if pair, ok := strings.CutPrefix(ref, "sub:"); ok {
				if id, region, scoped := strings.Cut(pair, ":"); scoped && regionRow(region) >= 0 {
					x.Subscriptions[youtubeRegionGroup(region, id)] = ref
				}
			}
		}
	}
	for _, s := range p.subs {
		x.Subscriptions[subGroupPrefix+s.id] = "sub:" + s.id
		for _, r := range regionTable {
			x.Subscriptions[regionGroup(r.code, s.id)] = "sub:" + s.id + ":" + r.code
		}
	}
	for _, n := range p.nodes {
		id, _, _ := strings.Cut(n.id, "~")
		x.Nodes[n.name] = id
		x.Fronts[n.name] = n.dialer
	}
	for _, pool := range p.pools {
		id := asStr(pool["id"])
		x.Pools[poolGroupPrefix+id] = id
		for _, v := range asList(pool["members"]) {
			x.Members[id] = append(x.Members[id], asStr(v))
			if p.fastPaths != nil {
				node := p.nodeName(poolMember(pool, asStr(v), p.nodes))
				front := x.Fronts[node]
				if p.fastPaths[front] && !slices.Contains(x.FrontPools[front], poolGroupPrefix+id) {
					if x.FrontPools == nil {
						x.FrontPools = map[string][]string{}
					}
					x.FrontPools[front] = append(x.FrontPools[front], poolGroupPrefix+id)
				}
			}
			if poolFront(pool) != "" {
				if x.Variants[id] == nil {
					x.Variants[id] = map[string]string{}
				}
				x.Variants[id][asStr(v)] = p.nodeName(poolMember(pool, asStr(v), p.nodes))
			}
		}
	}
	for _, raw := range asList(doc["exit_groups"]) {
		cfg := asMap(raw)
		if cfg["fast_recovery"] == true {
			x.FastExits = append(x.FastExits, "exit:"+asStr(cfg["id"]))
		}
	}
	if len(x.FastExits) > 0 || asMap(p.sensitive["ai"])["fast_recovery"] == true || asMap(p.sensitive["hq_ip"])["fast_recovery"] == true ||
		len(asMap(p.general["media_exits"])) != 0 {
		x.RecoveryFronts = map[string][]string{}
		if len(p.subs) > 0 {
			std, _ := p.baseFronts()
			x.RecoveryFronts[std.name] = std.proxies
		}
		if len(x.Pools) > 0 || len(x.FastExits) > 0 {
			daily, cost := p.landingGroups()
			x.FlowParents = map[string][]string{daily.name: daily.proxies, cost.name: cost.proxies}
		}
	}
	for _, g := range p.extra {
		if firstHop(g.name) && !strings.HasPrefix(g.name, frontPrefix) {
			continue
		}
		if x.Paths == nil {
			x.Paths = map[string]map[string]string{}
		}
		key := "exit:" + strings.TrimPrefix(g.name, exitPrefix)
		if firstHop(g.name) {
			key = "front:" + strings.TrimPrefix(g.name, frontPrefix)
		}
		if firstHop(g.name) && x.RecoveryFronts != nil {
			x.RecoveryFronts[g.name] = g.proxies
		}
		if firstHop(g.name) && p.fastPaths[g.name] {
			if x.FastFronts == nil {
				x.FastFronts = map[string][]string{}
			}
			x.FastFronts[g.name] = g.proxies
		}
		refs := map[string]string{g.name: key}
		for _, name := range g.proxies {
			switch {
			case x.Subscriptions[name] != "":
				refs[name] = x.Subscriptions[name]
			case x.Pools[name] != "":
				refs[name] = "pool:" + x.Pools[name]
			case x.Nodes[name] != "":
				refs[name] = "node:" + x.Nodes[name]
			case name == gStd:
				refs[name] = "standard"
			case name == gProxies:
				refs[name] = "PROXY"
			case name == "REJECT" || name == "DIRECT":
				refs[name] = name
			}
		}
		x.Paths[g.name] = refs
		if id, ok := strings.CutPrefix(g.name, exitPrefix); ok {
			x.Targets[g.name] = "exit:" + id
			if dns && x.FlowParents == nil {
				x.FlowParents = map[string][]string{}
			}
			if x.FlowParents != nil && g.typ == "fallback" {
				x.FlowParents[g.name] = g.proxies
			}
		}
	}
	for _, t := range customTargets {
		x.Targets[t.group] = t.key
	}
	return x
}
