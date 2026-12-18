// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

// Only emit identifiers from the validated document and coarse health data.
// Controller-supplied node names, hosts, addresses and provider URLs stay local.
type proxyStats struct {
	Alive   *bool
	Type    string
	Fixed   string
	Now     string
	All     []string
	History []struct {
		Delay *int
		Time  string
	}
}

func (p *proxyStats) online() bool { return p.Alive != nil && *p.Alive }

func (p *proxyStats) selectedFallback() bool {
	return strings.EqualFold(p.Type, "fallback") && slices.Contains(p.All, p.Now)
}

// The controller may omit timestamps. Only publish a parsed instant, never
// arbitrary strings from the controller, and never substitute the read time.
func (p *proxyStats) checkedAt() int64 {
	if n := len(p.History); n != 0 {
		if at, err := time.Parse(time.RFC3339Nano, p.History[n-1].Time); err == nil && at.Unix() > 0 {
			return at.Unix()
		}
	}
	return 0
}

type health struct {
	At       int64 `json:"at,omitempty"`
	Alive    *bool `json:"alive,omitempty"`
	Delay    int   `json:"delay,omitempty"`
	Front    *bool `json:"front,omitempty"`
	Failures int   `json:"failures,omitempty"`
}

func ReviewHealth(idx compiler.ReviewIndex, b []byte) map[string]any {
	var body struct{ Proxies map[string]proxyStats }
	if len(b) > 2<<20 || json.Unmarshal(b, &body) != nil || len(body.Proxies) == 0 {
		return nil
	}
	nodes := map[string]health{}
	variants := map[string]map[string]health{}
	byName := map[string]health{}
	groups := map[string]string{}
	pools := map[string]bool{}
	smart := map[string]bool{}
	poolAt := map[string]int64{}
	selected := map[string]string{}
	var pending map[string]bool
	for name, id := range idx.Nodes {
		a, ok := body.Proxies[name]
		if !ok {
			continue
		}
		x := health{Alive: a.Alive, At: a.checkedAt()}
		if front := idx.Fronts[name]; front != "" {
			f := body.Proxies[front]
			x.Front = f.Alive
			// A fallback can report alive while its selected REJECT adapter
			// blocks traffic. Report the selection without altering the core.
			if f.Now == "REJECT" {
				x.Front = nil
				if declaredGuard(&idx, front, "REJECT") && slices.Contains(f.All, f.Now) {
					available := false
					x.Front = &available
				}
			}
		}
		if count := len(a.History); count > 0 {
			if d := a.History[count-1].Delay; d != nil && *d > 0 && *d <= 65535 {
				x.Delay = *d
			}
			for j := count - 1; j >= 0 && a.History[j].Delay != nil && *a.History[j].Delay == 0; j-- {
				x.Failures++
			}
		}
		byName[name] = x
		if !strings.Contains(name, "~") {
			nodes[id] = x
		}
	}
	for group, id := range idx.Pools {
		a, ok := body.Proxies[group]
		if !ok || !poolMatches(&idx, group, &a) {
			if pending == nil {
				pending = map[string]bool{}
			}
			// A missing member list is not proof of a configuration change.
			pending[id] = a.All != nil
			continue
		}
		groups[id] = group
		if strings.EqualFold(a.Type, "smart") {
			smart[id] = true
		}
		if a.Alive != nil {
			pools[id] = *a.Alive
			if at := a.checkedAt(); at > 0 {
				poolAt[id] = at
			}
		}
		if names := idx.Variants[id]; len(names) > 0 {
			variants[id] = map[string]health{}
			for member, name := range names {
				if x, ok := byName[name]; ok {
					variants[id][member] = x
				}
			}
		}
		if now := idx.Nodes[a.Now]; now != "" && slices.Contains(a.All, a.Now) {
			selected[id] = now
		}
	}
	pins, blocked, media := reviewTargets(&idx, body.Proxies)
	h := map[string]any{"pins": pins, "smart_pools": smart, "pool_health": pools, "pool_at": poolAt, "paths": pathSelections(idx, body.Proxies, pins), "blocked": blocked, "per_pool": variants, "nodes": nodes, "selected": selected, "groups": groups, "media": media}
	if pending != nil {
		h["pool_pending"] = pending
	}
	return h
}

// Only return the selected member if it is in both the declared path
// and the live group. Never return arbitrary controller names or addresses.
func pathSelections(idx compiler.ReviewIndex, proxies map[string]proxyStats, pins map[string]string) map[string]string {
	out := map[string]string{}
	for name, refs := range idx.Paths {
		live, ok := proxies[name]
		if !ok || live.Now == "" || !slices.Contains(live.All, live.Now) {
			continue
		}
		if order := idx.FastFronts[name]; len(order) != 0 {
			if !live.selectedFallback() || !slices.Equal(order, live.All) {
				continue
			}
			if live.Fixed != "" {
				pins[refs[name]] = "fixed"
				if !slices.Contains(order, live.Fixed) {
					pins[refs[name]] = "stale"
				}
			}
		}
		if ref := refs[live.Now]; ref != "" && live.Now != name {
			out[refs[name]] = ref
		}
	}
	return out
}

// Look up the compiled policy each time. A guard must appear under its
// own group and map to itself; a display name alone cannot authorize it.
func declaredGuard(idx *compiler.ReviewIndex, group, guard string) bool {
	return idx.Paths[group][guard] == guard
}

func dailyTarget(idx *compiler.ReviewIndex, name string) bool {
	key := idx.Targets[name]
	return key == "PROXY"
}

func MediaTarget(t string) bool {
	return t == "YOUTUBE" || t == "NETFLIX" || t == "STREAM"
}

func sensitiveTarget(t string) bool { return t == "AI" || t == "HQ_IP" }

// RecoveryTarget recognizes snapshot keys only. A live operation must also
// check named groups against the active generation and their ordered members.
func RecoveryTarget(key string) bool {
	id, named := strings.CutPrefix(key, "exit:")
	return sensitiveTarget(key) || MediaTarget(key) || named && intent.ValidID(id)
}

func smartMarker(p *proxyStats) bool {
	return strings.Contains(strings.ToLower(p.Now), "smart")
}

// A Smart pool may identify the algorithm instead of a unique node.
// Require the actual in-order pool, including effective dialer overrides.
func poolMatches(idx *compiler.ReviewIndex, name string, p *proxyStats) bool {
	id := idx.Pools[name]
	if id == "" || len(p.All) == 0 || len(p.All) != len(idx.Members[id]) {
		return false
	}
	for i, member := range p.All {
		n := idx.Nodes[member]
		if n == "" || n != idx.Members[id][i] || !poolVariant(idx, id, n, member) {
			return false
		}
	}
	return true
}

func poolVariant(idx *compiler.ReviewIndex, id, node, name string) bool {
	if idx.Variants[id] != nil {
		return idx.Variants[id][node] == name
	}
	return !strings.Contains(name, "~")
}

// Read the pin, guard and selected path from the same controller row.
// A manually selected media path is still useful for diagnostics.
func reviewTargets(idx *compiler.ReviewIndex, proxies map[string]proxyStats) (map[string]string, map[string]string, map[string][]string) {
	pins, blocked := map[string]string{}, map[string]string{}
	out := map[string][]string{}
	for name, target := range idx.Targets {
		sensitive := sensitiveTarget(target)
		if !sensitive && !MediaTarget(target) && !slices.Contains(idx.FastExits, target) {
			continue
		}
		p := proxies[name]
		fallback := p.selectedFallback()
		if strings.HasPrefix(target, "exit:") && (!fallback || !slices.Equal(p.All, idx.FlowParents[name])) {
			continue
		}
		if fallback && p.Fixed != "" {
			pins[target] = "stale"
			if slices.Contains(p.All, p.Fixed) {
				pins[target] = "fixed"
			}
		}
		if sensitive {
			if fallback && p.Fixed == "" {
				if ref := mediaRef(idx, p.Now); ref != "" {
					out[target] = []string{ref}
				}
			}
			continue
		}
		// A guarded group may report REJECT before its first probe.
		if fallback && p.Now == "REJECT" && len(p.All) >= 2 && p.All[0] == "REJECT" {
			blocked[target] = "waiting"
			for _, child := range p.All[1:] {
				if member, ok := proxies[child]; !ok || len(member.History) > 0 {
					blocked[target] = "reject"
					break
				}
			}
		}
		var path []string
		for range 10 {
			a, ok := proxies[name]
			if !ok || idx.Pools[name] != "" && !poolMatches(idx, name, &a) {
				break
			}
			next := a.Now
			if strings.EqualFold(a.Type, "smart") && len(a.All) > 0 && next != "REJECT" && next != "DIRECT" && !slices.Contains(a.All, next) && (idx.Subscriptions[name] != "" || idx.Pools[name] != "" && smartMarker(&a)) {
				out[target] = append(path, "SMART")
				break
			}
			if next == "" {
				break
			}
			if len(a.All) > 0 && !slices.Contains(a.All, next) {
				break
			}
			if next == "REJECT" || next == "DIRECT" {
				out[target] = append(path, next)
				break
			}
			if idx.Subscriptions[name] != "" {
				if n := slices.Index(a.All, next); n >= 0 {
					out[target] = append(path, "#"+strconv.Itoa(n+1))
				}
				break
			}
			if id := idx.Pools[name]; id != "" {
				if node := idx.Nodes[next]; node != "" && slices.Contains(idx.Members[id], node) {
					out[target] = append(path, "node:"+node)
				}
				break
			}
			if id := idx.Pools[next]; id != "" {
				path = append(path, "pool:"+id)
			} else if ref := idx.Subscriptions[next]; ref != "" {
				path = append(path, ref)
			} else if t := idx.Targets[next]; t == "PROXY" || t == "LOW_COST" {
				path = append(path, t)
			}
			name = next
		}
	}
	return pins, blocked, out
}

func ReviewLive(idx compiler.ReviewIndex, q string, b []byte) map[string]any {
	return reviewLive(&idx, q, b, time.Time{}, "", "")
}

// ServicePath never uses a previous request to the same host. The local
// source socket and start instant must agree even on a failed handshake.
func ServicePath(idx *compiler.ReviewIndex, b []byte, start time.Time, q, addr, port string) map[string]string {
	if len(b) > 32<<10 || addr == "" || port == "" || port == "0" || start.IsZero() {
		return nil
	}
	r := reviewLive(idx, q, b, start, addr, port)
	if r["hits"] != 1 {
		return nil
	}
	m, _ := r["match"].(map[string]string)
	return m
}
func reviewLive(idx *compiler.ReviewIndex, q string, b []byte, start time.Time, addr, port string) map[string]any {
	var body struct {
		Connections []struct {
			Metadata struct {
				Host, DestinationIP, SourceIP, Network string
				SourcePort                             json.RawMessage
			}
			Rule, RulePayload, Start string
			Chains                   []string
			Download                 uint64
		}
	}
	if len(b) > 2<<20 || json.Unmarshal(b, &body) != nil || body.Connections == nil {
		return nil
	}
	// Compare only the public fields. Avoid encoding a map for every
	// matching connection, and keep counting after a mixed result.
	type match struct {
		path          dnsPath
		rule, service string
		front         string
	}
	count := 0
	var chosen match
	mixed := false
	for _, c := range body.Connections {
		if len(c.Chains) == 0 {
			continue
		}
		if !start.IsZero() {
			at, err := time.Parse(time.RFC3339Nano, c.Start)
			if err != nil || at.Before(start) || at.After(time.Now()) || c.Metadata.Network != "tcp" ||
				c.Metadata.SourceIP != addr || (string(c.Metadata.SourcePort) != port && string(c.Metadata.SourcePort) != strconv.Quote(port)) || !strings.EqualFold(c.Metadata.Host, q) {
				continue
			}
		} else if c.Download == 0 || (!strings.EqualFold(strings.TrimSuffix(c.Metadata.Host, "."), q) && c.Metadata.DestinationIP != q) {
			continue
		}
		count++
		if mixed {
			continue
		}
		m := match{path: redactedPath(idx, c.Chains)}
		if !start.IsZero() {
			if c.Chains[0] == "REJECT" {
				m.path.Exit = "reject"
			}
			// Only the associated selector, never an inferred live first hop.
			group := idx.Fronts[c.Chains[0]]
			m.front = idx.Paths[group][group]
		}
		switch c.Rule {
		case "Domain", "DomainSuffix", "DomainKeyword", "IPCIDR", "IPCIDR6", "RuleSet", "GeoIP", "GeoSite", "Match":
			m.rule = c.Rule
		}
		if k := strings.TrimSuffix(c.RulePayload, "_domain"); c.Rule == "RuleSet" && intent.KnownService(k) {
			m.service = k
		}
		if count == 1 {
			chosen = m
		} else if chosen != m {
			mixed = true
		}
	}
	result := map[string]any{"hits": count}
	if mixed {
		result["mixed"] = true
	} else if count > 0 {
		path := map[string]string{"exit": chosen.path.Exit, "target": chosen.path.Group, "pool": chosen.path.Pool,
			"node": chosen.path.Node, "service": chosen.service, "rule": chosen.rule, "front": chosen.front}
		for key, v := range path {
			if v == "" {
				delete(path, key)
			}
		}
		result["match"] = path
	}
	return result
}

func ReviewRules(raw []byte) []compiler.ObservedRule {
	var body struct{ Rules []compiler.ObservedRule }
	if len(raw) > 1<<20 || bytes.Count(raw, []byte("{")) > 24577 || json.Unmarshal(raw, &body) != nil || len(body.Rules) > 8192 {
		return nil
	}
	return body.Rules
}
