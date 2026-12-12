// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
)

// CacheReader receives only compiler-generated filenames. No domain, raw
// rule text, provider URL or personal-list entry is returned to the client.
type CacheReader func(file string) []byte

type RuleOverlap struct {
	Peer    int    `json:"peer"` // one based, zero for a built-in
	Service string `json:"service,omitempty"`
	Target  string `json:"target"`
	Count   int    `json:"count"`
	Full    bool   `json:"full"`
	Earlier bool   `json:"earlier"`
}
type RuleFinding struct {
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
	domains               []domainMatcher
	opaque                bool
}

func inspectRows(doc map[string]any) ([]inspectionRow, map[string]bool) {
	p := newPlan(doc)
	tagged := p.rules(doc, "")
	ids := map[string][]int{}
	for i, x := range asList(doc["custom_rules"]) {
		m := asMap(x)
		if m["disabled"] != true {
			key := customRule(m)
			if m["late"] == true {
				key = "late:" + key
			}
			ids[key] = append(ids[key], i+1)
		}
	}
	var rows []inspectionRow
	for _, t := range tagged[2:] {

		row := inspectionRow{text: t.text, target: ruleTarget(t.text)}
		key := t.text
		if t.seg == segAdblock {
			key = "late:" + key
		}
		if a := ids[key]; len(a) > 0 && (t.seg == segCustom || t.seg == segAdblock) {
			row.id = a[0]
			ids[key] = a[1:]
		}
		rows = append(rows, row)
	}
	return rows, p.pinned
}

// RuleDNSChanged computes the actual combined policy, including ordering,
// rather than assuming that the traffic target is also a DNS target.
func RuleDNSChanged(before, after map[string]any) bool {
	sig := func(d map[string]any) string {
		p := newPlan(d)
		m := model{customSets: customSetBehaviors(d)}
		m.setRules(p.rules(d, ""), len(asMap(d["service_routes"])) > 0)
		return dnsSig(m.dns)
	}
	return sig(before) != sig(after)
}

// Compare exact and suffix domains only. Keywords, wildcards and resolving
// IP rules are not evidence of full coverage.
func domainIndex(ms []domainMatcher) (map[domainMatcher]bool, bool) {
	idx := make(map[domainMatcher]bool, len(ms))
	limited := false
	for _, m := range ms {
		if (m.kind != 's' && m.kind != 'f') || strings.ContainsAny(m.v, "*?") || m.v == "" {
			limited = true
			continue
		}
		idx[m] = true
	}
	return idx, limited
}
func domainCovered(m domainMatcher, idx map[domainMatcher]bool) bool {
	if m.kind != 'f' && m.kind != 's' {
		return false
	}
	if idx[m] {
		return true
	}
	for v := m.v; v != ""; {
		if idx[domainMatcher{'s', v}] {
			return true
		}
		_, v, _ = strings.Cut(v, ".")
	}
	return false
}
func inspectTarget(t string) string {
	for name, v := range customTargets {
		if t == v {
			return name
		}
	}
	if strings.HasPrefix(t, poolGroupPrefix) {
		return "pool:" + strings.TrimPrefix(t, poolGroupPrefix)
	}
	return ""
}

// AttachRuleHits reports only counters, and only for the same position,
// type, payload and target. Controller resets are not evidence of disuse.
func AttachRuleHits(doc map[string]any, findings []RuleFinding, body []byte) {
	if asStr(doc["personal_ref"]) != "" {
		return
	}
	var data struct {
		Rules []struct {
			Type, Payload, Proxy string
			Extra                struct {
				HitCount  *uint64
				MissCount uint64
				Disabled  bool
			}
		}
	}
	rows, _ := inspectRows(doc)
	if json.Unmarshal(body, &data) != nil || len(data.Rules) != len(rows)+2 {
		return
	}
	for i, r := range rows {
		if r.id == 0 || r.id > len(findings) {
			continue
		}
		x := data.Rules[i+2]
		f := strings.Split(r.text, ",")
		if !x.Extra.Disabled && strings.EqualFold(strings.ReplaceAll(f[0], "-", ""), x.Type) && f[1] == x.Payload && r.target == x.Proxy {
			findings[r.id-1].Hits = x.Extra.HitCount
			findings[r.id-1].Misses = x.Extra.MissCount
		}
	}
}

func InspectRules(ctx context.Context, doc map[string]any, low bool, read CacheReader) ([]RuleFinding, bool) {
	rows, pinned := inspectRows(doc)
	custom := customSetSpecs(doc)
	rules := asList(doc["custom_rules"])
	out := make([]RuleFinding, len(rules))
	for i, x := range rules {
		out[i] = RuleFinding{Index: i + 1, Kind: "unchecked"}
		if asMap(x)["disabled"] == true {
			out[i].Kind = "disabled"
		}
	}
	var want []string
	requested := map[string]bool{}
	for _, r := range rows {
		if low && r.id == 0 && strings.HasPrefix(r.text, "RULE-SET,") {
			src, ok := providerSource(strings.Split(r.text, ",")[1])
			if k, found := strings.CutPrefix(src[1], "geosite/"); ok && found && !requested[k] {
				want = append(want, k)
				requested[k] = true
			}
		}
		if strings.HasPrefix(r.text, "GEOSITE,") {
			k := strings.ToLower(strings.Split(r.text, ",")[1])
			if !requested[k] {
				want = append(want, k)
				requested[k] = true
			}
		}
	}
	var geo map[string][]domainMatcher
	if len(want) > 0 {
		limit := 0
		if low {
			limit = 96 << 10
		}
		geo = readCategories(read("GeoSite.dat"), want, limit)
	}
	partial := low || asStr(doc["personal_ref"]) != ""
	remainingDomains := 450000
	load := func(r *inspectionRow) {
		f := strings.Split(r.text, ",")
		if len(f) < 3 {
			return
		}
		switch f[0] {
		case "DOMAIN", "DOMAIN-SUFFIX", "GEOSITE":
			e := effRule(r.text, -1, geo, nil)
			r.domains, r.opaque = e.ms, e.unknown
		case "RULE-SET":
			n := f[1]
			path := n + ".mrs"
			if c, ok := custom[n]; ok {
				if c.behavior == "ipcidr" {
					return
				}
				path = n + "." + customSetExt[c.format]
			} else {
				src, ok := providerSource(n)
				if !ok || src[0] != "domain" {
					return
				}
				r.service = strings.TrimSuffix(n, "_domain")
				if low {
					// A GeoSite category is only a hint: MRS may be pinned to
					// a different revision. Never certify full coverage here.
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
			if c, ok := custom[n]; !ok || c.behavior == "domain" && c.format != "yaml" {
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
	seen := map[string]int{}
	var candidates []int
	for j := range rows {
		r := &rows[j]
		if r.id == 0 {
			continue
		}
		o := &out[r.id-1]
		o.Kind = "none"
		if id := seen[r.text]; id != 0 {
			o.Kind = "duplicate"
			o.Matches = []RuleOverlap{{Peer: id, Earlier: true, Full: true, Target: inspectTarget(r.target)}}
			continue
		}
		seen[r.text] = r.id
		load(r)
		o.Total = len(r.domains)
		o.Limited = r.opaque
		if o.Total > 0 {
			candidates = append(candidates, j)
		} else {
			o.Kind = "unchecked"
		}
	}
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
			count := 0
			for _, m := range a.domains {
				if domainCovered(m, index) {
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
				for m := range index {
					if m.v == v || strings.HasSuffix(m.v, "."+v) {
						count++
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
			o.Matches = append(o.Matches, RuleOverlap{r.id, r.service, inspectTarget(r.target), count, full, j < i})
			if a.target != r.target {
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
func inspectDomainLines(b []byte, lines int) ([]domainMatcher, bool) {
	out := make([]domainMatcher, 0, lines)
	limited := false
	for line := range strings.Lines(string(b)) {
		v := strings.TrimSpace(line)
		if v == "" || v[0] == '#' {
			continue
		}
		kind := byte('f')
		if strings.HasPrefix(v, "+.") {
			kind = 's'
			v = v[2:]
		}
		if len(v) == 0 || len(v) > 253 || v[0] == '.' || strings.ContainsAny(v, " ,/:*?\t") {
			limited = true
			continue
		}
		out = append(out, domainMatcher{kind, strings.ToLower(v)})
	}
	return out, limited
}
