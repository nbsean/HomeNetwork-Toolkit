// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"bytes"
	"context"
	"maps"
	"net/netip"
	"strings"
)

// CacheReader receives only compiler-generated filenames. No domain, raw
// rule text, provider URL or personal-list entry is returned to the client.
type CacheReader func(file string) []byte

type RuleOverlap struct {
	Reordered bool   `json:"reordered,omitempty"`
	DNS       bool   `json:"dns_conflict,omitempty"`
	Peer      int    `json:"peer"` // one based, zero for a built-in
	Service   string `json:"service,omitempty"`
	Target    string `json:"target"`
	Count     int    `json:"count"`
	Full      bool   `json:"full"`
	Earlier   bool   `json:"earlier"`
}
type RuleFinding struct {
	Suggest bool          `json:"suggest,omitempty"`
	Index   int           `json:"index"`
	Kind    string        `json:"kind"`
	Total   int           `json:"total,omitempty"`
	Matches []RuleOverlap `json:"matches,omitempty"`
	Limited bool          `json:"limited,omitempty"`
	Hits    *uint64       `json:"hits,omitempty"`
	Misses  uint64        `json:"misses,omitempty"`
}
type inspectionRow struct {
	id                    int
	text, target, service string
	dns                   string
	domains               []domainMatcher
	opaque                bool
	queried, hit          bool
}

func inspectRows(doc map[string]any) ([]inspectionRow, map[string]bool) {
	p := newPlan(doc)
	tagged := p.rules(doc, "")
	ids := map[taggedRule][]int{}
	sources := SourceMatches(doc)
	for i, x := range asList(doc["custom_rules"]) {
		m := asMap(x)
		if m["disabled"] != true {
			key := taggedRule{customTier(m, p.general["layered_rules"] == true), sharedLine(m, sources[i+1])}
			ids[key] = append(ids[key], i+1)
		}
	}
	var rows []inspectionRow
	for _, t := range tagged[2:] {

		row := inspectionRow{text: t.text, target: ruleTarget(t.text)}
		if a := ids[t]; len(a) > 0 {
			row.id = a[0]
			ids[t] = a[1:]
		}
		rows = append(rows, row)
	}
	return rows, p.pinned
}

// RuleDNSChanged computes the actual combined policy, including ordering,
// rather than assuming that the traffic target is also a DNS target.
func RuleDNSChanged(before, after map[string]any) bool {
	build := func(d map[string]any) model {
		p := newPlan(d)
		m := model{dnsVia: p.dnsVia, customSets: customSetSpecs(d)}
		m.setRules(p.rules(d, ""), len(activeRoutes(d)) > 0)
		return m
	}
	a, b := build(before), build(after)
	return !sameDNS(a.dns, b.dns) || !maps.EqualFunc(a.inlineDNS, b.inlineDNS, sameList)
}

// One index entry per domain. Keep both kinds for distinct conflict
// counts. Keywords and wildcard matches cannot prove full coverage.
const (
	exactBit  byte = 1
	suffixBit byte = 2
)

func domainIndex(ms []domainMatcher) (map[string]byte, bool) {
	idx := make(map[string]byte, len(ms))
	limited := false
	for _, m := range ms {
		if (m.kind != 's' && m.kind != 'f') || strings.ContainsAny(m.v, "*?") || m.v == "" {
			limited = true
			continue
		}
		bit := exactBit
		if m.kind == 's' {
			bit = suffixBit
		}
		idx[m.v] |= bit
	}
	return idx, limited
}

func childDomain(name, parent string) bool {
	n := len(name) - len(parent)
	return n > 0 && name[n-1] == '.' && strings.HasSuffix(name, parent)
}

func domainCovered(m domainMatcher, idx map[string]byte) bool {
	if m.kind != 's' && m.kind != 'f' {
		return false
	}
	for v := m.v; v != ""; {
		bits := idx[v]
		if bits&suffixBit != 0 || bits&exactBit != 0 && m.kind == 'f' && v == m.v {
			return true
		}
		_, v, _ = strings.Cut(v, ".")
	}
	return false
}

func inspectTarget(t string) string {
	for _, target := range customTargets {
		if t == target.group {
			return target.key
		}
	}
	if strings.HasPrefix(t, exitPrefix) {
		return "exit:" + strings.TrimPrefix(t, exitPrefix)
	}
	if strings.HasPrefix(t, poolGroupPrefix) {
		return "pool:" + strings.TrimPrefix(t, poolGroupPrefix)
	}
	return ""
}

type ObservedRule struct {
	Type, Payload, Proxy string
	Extra                struct {
		HitCount  *uint64
		MissCount uint64
		Disabled  bool
	}
}

// AttachRuleHits reports only counters, and only for the same position,
// type, payload and target. Controller resets are not evidence of disuse.
func AttachRuleHits(doc map[string]any, findings []RuleFinding, observed []ObservedRule) {
	if asStr(doc["personal_ref"]) != "" {
		return
	}
	rows, _ := inspectRows(doc)
	if len(observed) != len(rows)+2 {
		return
	}
	for i, r := range rows {
		if r.id == 0 || r.id > len(findings) {
			continue
		}
		x := observed[i+2]
		kind, payload, _, ok := ruleFields(r.text)
		if ok && !x.Extra.Disabled && strings.EqualFold(strings.ReplaceAll(kind, "-", ""), x.Type) && payload == x.Payload && r.target == x.Proxy {
			findings[r.id-1].Hits = x.Extra.HitCount
			findings[r.id-1].Misses = x.Extra.MissCount
		}
	}
}

func InspectRules(ctx context.Context, doc map[string]any, low bool, read CacheReader) ([]RuleFinding, bool) {
	return inspect(ctx, doc, low, read, nil, nil)
}

// InspectLocalRules enables bounded category streaming for low-memory routers.
func InspectLocalRules(ctx context.Context, doc map[string]any, low bool, read CacheReader, sites GeoStream) ([]RuleFinding, bool) {
	return inspect(ctx, doc, low, read, nil, sites)
}
func inspect(ctx context.Context, doc map[string]any, low bool, read CacheReader, query *RouteReview, sites GeoStream) ([]RuleFinding, bool) {
	rows, pinned := inspectRows(doc)
	custom := customSetSpecs(doc)
	rules := asList(doc["custom_rules"])
	layered := asMap(doc["general"])["layered_rules"] == true
	out := make([]RuleFinding, len(rules))
	for i, x := range rules {
		out[i] = RuleFinding{Index: i + 1, Kind: "unchecked"}
		if asMap(x)["disabled"] == true {
			out[i].Kind = "disabled"
		}
	}
	var want []string
	requested := map[string]bool{}
	for j := range rows {
		r := &rows[j]
		kind, payload, _, _ := ruleFields(r.text)
		// Compare the resolver each rule would select if it won, including
		// later identical lines shadowed by customDNS's first occurrence.
		if layered && query == nil && r.target != "REJECT" {
			domain := kind == "DOMAIN" || kind == "DOMAIN-SUFFIX"
			if kind == "RULE-SET" {
				src, _ := providerSource(payload)
				domain = domainPolicy(payload, src[0]) || custom[payload].behavior == "domain"
			}
			if domain {
				r.dns = r.target
				if r.id != 0 {
					if via := asStr(asMap(rules[r.id-1])["dns_target"]); via != "" {
						r.dns = resolveRuleTarget(via)
					}
				}
				if dnsDirectFirst(r.dns) {
					r.dns = "DIRECT"
				}
			}
		}
		if low && r.id == 0 && kind == "RULE-SET" {
			src, ok := providerSource(payload)
			if k, found := strings.CutPrefix(src[1], "geosite/"); ok && found && !requested[k] {
				want = append(want, k)
				requested[k] = true
			}
		}
		if kind == "GEOSITE" {
			k := strings.ToLower(payload)
			if !requested[k] {
				want = append(want, k)
				requested[k] = true
			}
		}
	}
	var geo map[string][]domainMatcher
	loadGeo := func() {
		if len(want) > 0 && geo == nil {
			limit := 0
			if low {
				if sites != nil {
					targets := []domainMatcher{}
					if query != nil {
						targets = append(targets, domainMatcher{'f', query.query})
					} else {
						for _, x := range rules {
							m := asMap(x)
							if m["disabled"] == true {
								continue
							}
							switch m["type"] {
							case "DOMAIN":
								targets = append(targets, domainMatcher{'f', asStr(m["value"])})
							case "DOMAIN-SUFFIX":
								targets = append(targets, domainMatcher{'s', asStr(m["value"])})
							}
						}
					}
					geo = streamMatches(ctx, sites, want, targets)
					return
				}
				limit = smallSite
			}
			geo = readCategories(read("GeoSite.dat"), want, limit)
		}
	}
	partial := low || asStr(doc["personal_ref"]) != ""
	remainingDomains := 450000
	if low {
		remainingDomains = 32000 // even a 256 KiB file can contain 262k empty lines
	}
	load := func(r *inspectionRow) {
		kind, payload, _, ok := ruleFields(r.text)
		if !ok {
			return
		}
		switch kind {
		case "DOMAIN", "DOMAIN-SUFFIX":
			r.domains = []domainMatcher{{domainKind(kind), payload}}
		case "GEOSITE":
			loadGeo()
			r.domains = geo[strings.ToLower(payload)]
			r.opaque = low || len(r.domains) == 0
		case "RULE-SET":
			n := payload
			path := n + ".mrs"
			if c, ok := custom[n]; ok {
				if c.behavior == "ipcidr" {
					return
				}
				path = n + "." + customSetExt[c.format]
			} else if _, ok := sukka.lookup(n); ok {
				path = n + ".txt"
				r.service = n
			} else {
				src, ok := providerSource(n)
				if !ok || src[0] != "domain" {
					return
				}
				r.service = strings.TrimSuffix(n, "_domain")
				if low {
					// A GeoSite category is only a hint: MRS may be pinned to
					// a different revision. Never certify full coverage here.
					loadGeo()
					r.domains = geo[strings.TrimPrefix(src[1], "geosite/")]
					r.opaque = true
					return
				}
				if pinned[n] {
					path = "hn-" + strings.TrimSpace(serviceRevision) + "-" + path
				}
			}
			b := read(path)
			// Avoid a large allocation for a corrupt file with millions of
			// empty lines. The parser counts only domain matchers.
			lines := bytes.Count(b, []byte{'\n'}) + 1
			if lines > remainingDomains {
				partial = true
				r.opaque = true
				return
			}
			remainingDomains -= lines
			if sk, ok := sukka.lookup(n); ok && sk[0] == "classical" {
				r.domains, r.opaque = setMatchers(b)
				r.opaque = true
			} else if c, ok := custom[n]; !ok || c.behavior == "domain" && c.format != "yaml" {
				if query != nil {
					r.queried = true
					r.hit, r.opaque = reviewDomainLines(b, query.query)
					return
				}
				r.domains, r.opaque = inspectDomainLines(b, lines)
			} else {
				r.domains, r.opaque = setMatchers(b)
			}
			r.opaque = r.opaque || len(r.domains) == 0
			if c, ok := custom[n]; ok && (c.behavior == "classical" || c.format == "yaml") {
				r.opaque = true
			}
		}
		for _, m := range r.domains {
			if m.kind != 's' && m.kind != 'f' || strings.ContainsAny(m.v, "*?") {
				r.opaque = true
				break
			}
		}
		if r.opaque {
			partial = true
		}
	}
	if query != nil {
		query.lookup(ctx, doc, rows, load, partial)
		return nil, query.Partial
	}
	seen := map[string]int{}
	var candidates []int
	for j := range rows {
		r := &rows[j]
		if r.id == 0 {
			continue
		}
		o := &out[r.id-1]
		o.Kind = "none"
		if pos := seen[r.text]; pos != 0 {
			prev := rows[pos-1]
			o.Kind = "duplicate"
			diff := prev.dns != r.dns
			if diff {
				o.Kind = "conflict"
				// Editing the first rule must also show the later DNS exception.
				first := &out[prev.id-1]
				first.Kind = "conflict"
				if len(first.Matches) < 12 {
					first.Matches = append(first.Matches, RuleOverlap{Peer: r.id, Full: true, Target: inspectTarget(r.target), DNS: true})
				} else {
					first.Limited, partial = true, true
				}
			}
			o.Matches = []RuleOverlap{{Peer: prev.id, Earlier: true, Full: true, Target: inspectTarget(r.target), DNS: diff}}
			continue
		}
		seen[r.text] = j + 1
		load(r)
		o.Total = len(r.domains)
		o.Limited = r.opaque
		if o.Total > 0 {
			candidates = append(candidates, j)
		} else {
			o.Kind = "unchecked"
		}
	}
	inspectPrefixes(rows, out)
	if len(candidates) == 0 {
		return out, partial
	}
	// Index one provider at a time. Bound comparisons even with many large
	// lists; a partial analysis never promotes a candidate to safe deletion.
	budget := 16000000
	for j := range rows {
		if ctx.Err() != nil {
			return out, true
		}
		r := &rows[j]
		if r.id == 0 {
			load(r)
		}
		if len(r.domains) == 0 {
			continue
		}
		index, limited := domainIndex(r.domains)
		partial = partial || limited
		for _, i := range candidates {
			a := &rows[i]
			if i == j {
				continue
			}
			o := &out[a.id-1]
			budget -= len(a.domains)
			if budget < 0 || ctx.Err() != nil {
				return out, true
			}
			// A single provider entry needs no per-label map lookups. The
			// existing comparison limit still charges every inspected item.
			count := 0
			for _, m := range a.domains {
				if len(r.domains) == 1 && !limited {
					t := r.domains[0]
					if (m.kind == 's' || m.kind == 'f') && (m == t || t.kind == 's' && (m.v == t.v || childDomain(m.v, t.v))) {
						count++
					}
				} else if domainCovered(m, index) {
					count++
				}
			}
			full := count == len(a.domains) && !a.opaque && !r.opaque
			if count == 0 && len(a.domains) == 1 && a.domains[0].kind == 's' {
				// Broad custom suffix can capture many entries of a smaller service.
				budget -= len(r.domains)
				if budget < 0 {
					return out, true
				}
				v := a.domains[0].v
				for name, bits := range index {
					if name == v || childDomain(name, v) {
						count++
						if bits == exactBit|suffixBit {
							count++
						}
					}
				}
			}
			if count == 0 {
				continue
			}
			if len(o.Matches) >= 12 {
				o.Limited = true
				partial = true
				continue
			}
			diff := a.dns != "" && r.dns != "" && a.dns != r.dns
			o.Matches = append(o.Matches, RuleOverlap{Peer: r.id, Service: r.service, Target: inspectTarget(r.target), Count: count, Full: full, Earlier: j < i, DNS: diff})
			if a.target != r.target || diff {
				o.Kind = "conflict"
			} else if o.Kind != "conflict" {
				if full {
					o.Kind = "covered"
				} else if o.Kind == "none" {
					o.Kind = "partial"
				}
			}
		}
		if r.id == 0 {
			r.domains = nil
		}
	}
	return out, partial
}

// Most large providers are plain domain lists. Iterate without allocating
// a slice of lines or splitting each line into comma-separated fields.
func listDomain(v string) domainMatcher {
	kind := byte('f')
	if strings.HasPrefix(v, "+.") {
		kind = 's'
		v = v[2:]
	}
	if len(v) == 0 || len(v) > 253 || v[0] == '.' || strings.ContainsAny(v, " ,/:*?\t") {
		return domainMatcher{}
	}
	return domainMatcher{kind, strings.ToLower(v)}
}

func inspectDomainLines(b []byte, lines int) ([]domainMatcher, bool) {
	out := make([]domainMatcher, 0, lines)
	limited := false
	for line := range strings.Lines(string(b)) {
		v := strings.TrimSpace(line)
		if v == "" || v[0] == '#' {
			continue
		}
		m := listDomain(v)
		if m.kind == 0 {
			limited = true
			continue
		}
		out = append(out, m)
	}
	return out, limited
}

// A single-destination preview only needs the hit and completeness flags.
// Scan even after a hit so malformed entries cannot turn into proof.
func reviewDomainLines(b []byte, q string) (hit, limited bool) {
	valid := false
	for line := range bytes.Lines(b) {
		v := bytes.TrimSpace(line)
		if len(v) == 0 || v[0] == '#' {
			continue
		}
		if len(v) > 255 {
			limited = true
			continue
		}
		m := listDomain(string(v))
		if m.kind == 0 {
			limited = true
			continue
		}
		valid = true
		if !hit && (q == m.v || m.kind == 's' && childDomain(q, m.v)) {
			hit = true
		}
	}
	return hit, limited || !valid
}

// Report address overlaps conservatively. Resolving and no-resolve rules
// may behave differently for a domain, so they never prove safe deletion.
func inspectPrefixes(rows []inspectionRow, out []RuleFinding) {
	type prefixRow struct {
		i int
		p netip.Prefix
	}
	var ips []prefixRow
	for i, r := range rows {
		if !strings.HasPrefix(r.text, "IP-CIDR") {
			continue
		}
		_, payload, _, ok := ruleFields(r.text)
		if !ok {
			continue
		}
		if p, e := netip.ParsePrefix(payload); e == nil {
			ips = append(ips, prefixRow{i, p})
		}
	}
	for _, a := range ips {
		r := rows[a.i]
		if r.id == 0 {
			continue
		}
		o := &out[r.id-1]
		if o.Kind == "duplicate" {
			continue
		}
		o.Kind = "none"
		o.Total = 1
		for _, b := range ips {
			if b.i == a.i || !a.p.Overlaps(b.p) {
				continue
			}
			x := rows[b.i]
			if r.target != x.target {
				o.Kind = "conflict"
			} else if o.Kind != "conflict" {
				o.Kind = "partial"
			}
			if len(o.Matches) >= 12 {
				o.Limited = true
				continue
			}
			o.Matches = append(o.Matches, RuleOverlap{Peer: x.id, Target: inspectTarget(x.target), Earlier: b.i < a.i, Count: 1})
		}
	}
}
