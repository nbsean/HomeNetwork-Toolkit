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
		f := strings.Split(r.text, ",")
		if len(f) < 2 {
			q.Partial = true
			continue
		}
		found := false
		switch f[0] {
		case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD":
			if ip {
				continue
			}
			d := strings.ToLower(f[1])
			found = q.query == d || f[0] == "DOMAIN-SUFFIX" && strings.HasSuffix(q.query, "."+d) || f[0] == "DOMAIN-KEYWORD" && strings.Contains(q.query, d)
		case "IP-CIDR", "IP-CIDR6":
			if !ip {
				if !strings.HasSuffix(r.text, ",no-resolve") {
					q.Partial = true
				}
				continue
			}
			prefix, e := netip.ParsePrefix(f[1])
			found = e == nil && prefix.Contains(addr)
		case "GEOSITE", "RULE-SET":
			if ip {
				if f[0] == "RULE-SET" {
					if spec, ok := providerSource(f[1]); !ok || spec[0] != "domain" {
						q.Partial = true
					}
				}
				continue
			}
			if h, ok := q.hints[f[0]+","+f[1]]; ok || load == nil {
				q.Partial = q.Partial || !ok || h.partial
				found = h.hit
				r.service = h.service
				break
			}
			if f[0] == "RULE-SET" {
				if spec, ok := providerSource(f[1]); ok && spec[0] != "domain" && strings.HasSuffix(r.text, ",no-resolve") {
					continue
				}
			}
			load(r)
			if r.opaque || len(r.domains) == 0 {
				q.Partial = true
			}
			for _, m := range r.domains {
				if m.kind == 'f' && m.v == q.query || m.kind == 's' && (m.v == q.query || strings.HasSuffix(q.query, "."+m.v)) || m.kind == 'k' && strings.Contains(q.query, m.v) {
					found = true
					break
				}
			}
			if q.hints != nil {
				q.hints[f[0]+","+f[1]] = hint{found, r.opaque || len(r.domains) == 0, r.service}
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
		q.Kind = f[0]
		q.Index = r.id
		q.Target = inspectTarget(r.target)
		if r.target == gNoMatch {
			q.Target = gNoMatch
		}
		if intent.KnownService(r.service) {
			q.Service = r.service
		}
		if doc != nil && !ip && (f[0] == "DOMAIN" || f[0] == "DOMAIN-SUFFIX") && asMap(doc["general"])["layered_rules"] == true && r.target != "REJECT" {
			q.DNS = q.Target
			if via := customDNS(doc)[r.text]; via != "" {
				q.DNS = inspectTarget(via)
			} else if dnsDirectFirst[r.target] {
				q.DNS = "DIRECT"
			}
		}
		if doc != nil && !ip && f[0] == "RULE-SET" {
			m := model{dnsVia: customDNS(doc), customSets: customSetBehaviors(doc)}
			m.setRules(newPlan(doc).rules(doc, ""), len(activeRoutes(doc)) > 0)
			for _, d := range m.dns.policy {
				if !strings.HasPrefix(d.key, "rule-set:") || !strings.Contains(","+strings.TrimPrefix(d.key, "rule-set:")+",", ","+f[1]+",") || len(d.vals) == 0 {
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
	// Dependency evidence for confirmed service outages only. This map
	// never arms front monitoring or changes the core's probe schedule.
	RecoveryFronts                map[string][]string
	Weak                          bool
	Paths                         map[string]map[string]string
	Nodes, Fronts, Pools, Targets map[string]string
	Subscriptions                 map[string]string
	Members                       map[string][]string
	Variants                      map[string]map[string]string
}

func IndexForReview(doc map[string]any) ReviewIndex {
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
	for _, key := range []string{"ai", "hq_ip"} {
		if asMap(p.sensitive[key])["fast_recovery"] == true {
			x.RecoveryFronts = map[string][]string{}
			if len(p.subs) > 0 {
				std, _ := p.baseFronts()
				x.RecoveryFronts[std.name] = std.proxies
			}
			break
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
		}
	}
	for k, v := range customTargets {
		x.Targets[v] = k
	}
	return x
}
