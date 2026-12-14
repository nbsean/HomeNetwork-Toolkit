// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

// Only emit identifiers from the validated document and coarse health data.
// Controller-supplied node names, hosts, addresses and provider URLs stay local.
type proxyStats struct {
	Alive   *bool
	Now     string
	History []struct{ Delay int }
}
type health struct {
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
	selected := map[string]string{}
	for name, id := range idx.Nodes {
		a, ok := body.Proxies[name]
		if !ok {
			continue
		}
		x := health{Alive: a.Alive}
		if front := idx.Fronts[name]; front != "" {
			x.Front = body.Proxies[front].Alive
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
	return map[string]any{"per_pool": variants, "nodes": nodes, "selected": selected, "groups": groups}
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
