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
		Delay int
		Time  string
	}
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
	pins := map[string]string{}
	pools := map[string]bool{}
	poolAt := map[string]int64{}
	for name, key := range idx.Targets {
		a := body.Proxies[name]
		if !MediaTarget(key) || a.Fixed == "" || !strings.EqualFold(a.Type, "fallback") || !slices.Contains(a.All, a.Now) {
			continue
		}
		if slices.Contains(a.All, a.Fixed) {
			pins[key] = "fixed"
		} else {
			pins[key] = "stale"
		}
	}
	selected := map[string]string{}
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
				if idx.Paths[front][f.Now] == "REJECT" && slices.Contains(f.All, f.Now) {
					available := false
					x.Front = &available
				}
			}
		}
		if count := len(a.History); count > 0 {
			x.Delay = a.History[count-1].Delay
			for j := count - 1; j >= 0 && a.History[j].Delay == 0; j-- {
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
		if !ok {
			continue
		}
		groups[id] = group
		if a.Alive != nil && poolMatches(&idx, group, &a) {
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
		now := idx.Nodes[a.Now]
		for _, member := range idx.Members[id] {
			if now != "" && member == now {
				selected[id] = now
				break
			}
		}
	}
	return map[string]any{"pins": pins, "pool_health": pools, "pool_at": poolAt, "paths": pathSelections(idx, body.Proxies), "blocked": blockedMedia(idx, body.Proxies), "per_pool": variants, "nodes": nodes, "selected": selected, "groups": groups, "media": mediaPaths(idx, body.Proxies)}
}

// Only return the selected member if it is in both the declared path
// and the live group. Never return arbitrary controller names or addresses.
func pathSelections(idx compiler.ReviewIndex, proxies map[string]proxyStats) map[string]string {
	out := map[string]string{}
	for name, refs := range idx.Paths {
		live, ok := proxies[name]
		if !ok || live.Now == "" || !slices.Contains(live.All, live.Now) {
			continue
		}
		if ref := refs[live.Now]; ref != "" && live.Now != name {
			out[refs[name]] = ref
		}
	}
	return out
}

func MediaTarget(t string) bool {
	return t == "YOUTUBE" || t == "NETFLIX" || t == "STREAM"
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
		if n == "" || n != idx.Members[id][i] || idx.Variants[id] != nil && idx.Variants[id][n] != member {
			return false
		}
	}
	return true
}

// Follow controller selections. Return only known IDs and member positions.
func mediaPaths(idx compiler.ReviewIndex, proxies map[string]proxyStats) map[string][]string {
	out := map[string][]string{}
	for name, target := range idx.Targets {
		if target == "AI" || target == "HQ_IP" {
			p := proxies[name]
			if p.Fixed == "" && strings.EqualFold(p.Type, "fallback") && slices.Contains(p.All, p.Now) {
				if ref := mediaRef(&idx, p.Now); ref != "" {
					out[target] = []string{ref}
				}
			}
			continue
		}
		if !MediaTarget(target) {
			continue
		}
		var path []string
		for range 10 {
			a, ok := proxies[name]
			if !ok {
				break
			}
			next := a.Now
			if strings.EqualFold(a.Type, "smart") && len(a.All) > 0 && next != "REJECT" && next != "DIRECT" && !slices.Contains(a.All, next) && (idx.Subscriptions[name] != "" || poolMatches(&idx, name, &a) && smartMarker(&a)) {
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
	return out
}
func ReviewLive(idx compiler.ReviewIndex, q string, b []byte) map[string]any {
	var body struct {
		Connections []struct {
			Metadata          struct{ Host, DestinationIP string }
			Rule, RulePayload string
			Chains            []string
			Download          uint64
		}
	}
	if len(b) > 2<<20 || json.Unmarshal(b, &body) != nil || body.Connections == nil {
		return nil
	}
	result := map[string]any{"hits": 0}
	count := 0
	var chosen string
	for _, c := range body.Connections {
		if c.Download == 0 || len(c.Chains) == 0 || (!strings.EqualFold(strings.TrimSuffix(c.Metadata.Host, "."), q) && c.Metadata.DestinationIP != q) {
			continue
		}
		count++
		path := map[string]string{}
		switch c.Rule {
		case "Domain", "DomainSuffix", "DomainKeyword", "IPCIDR", "IPCIDR6", "RuleSet", "GeoIP", "GeoSite", "Match":
			path["rule"] = c.Rule
		}
		if k := strings.TrimSuffix(c.RulePayload, "_domain"); c.Rule == "RuleSet" && intent.KnownService(k) {
			path["service"] = k
		}
		for _, name := range c.Chains {
			if id := idx.Nodes[name]; id != "" {
				path["node"] = id
			}
			if id := idx.Pools[name]; id != "" {
				path["pool"] = id
			}
			if id := idx.Targets[name]; id != "" {
				path["target"] = id
			}
		}
		if c.Chains[0] == "DIRECT" {
			path["exit"] = "direct"
		} else {
			path["exit"] = "policy"
		}
		key, _ := json.Marshal(path)
		if count == 1 {
			chosen = string(key)
			result["match"] = path
		} else if chosen != string(key) {
			delete(result, "match")
			result["mixed"] = true
		}
	}
	result["hits"] = count
	return result
}

func ReviewRules(raw []byte) []compiler.ObservedRule {
	var body struct{ Rules []compiler.ObservedRule }
	if len(raw) > 1<<20 || bytes.Count(raw, []byte("{")) > 24577 || json.Unmarshal(raw, &body) != nil || len(body.Rules) > 8192 {
		return nil
	}
	return body.Rules
}

// A newly started fallback may report REJECT before its first probe. Only
// present "waiting" while no member has reported a result.
func blockedMedia(idx compiler.ReviewIndex, proxies map[string]proxyStats) map[string]string {
	out := map[string]string{}
	for name, key := range idx.Targets {
		g := proxies[name]
		if !MediaTarget(key) || !strings.EqualFold(g.Type, "fallback") || g.Now != "REJECT" || len(g.All) < 2 || g.All[0] != "REJECT" {
			continue
		}
		out[key] = "waiting"
		for _, child := range g.All[1:] {
			if p, ok := proxies[child]; !ok || len(p.History) > 0 {
				out[key] = "reject"
				break
			}
		}
	}
	return out
}
