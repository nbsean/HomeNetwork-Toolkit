// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"slices"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

const frontPrefix = "Front-"
const rolePrefix = "FrontRole-"
const exitPrefix = "Exit-"

func firstHop(name string) bool {
	return strings.HasPrefix(name, frontPrefix) || strings.HasPrefix(name, rolePrefix)
}
func customPath(name string) bool { return firstHop(name) || strings.HasPrefix(name, exitPrefix) }

func (p *plan) paths(doc map[string]any) {
	for _, raw := range asList(doc["self_pools"]) {
		pool := asMap(raw)
		if pool["auto"] != nil {
			cp := map[string]any{}
			for k, v := range pool {
				cp[k] = v
			}
			cp["members"] = intent.PoolMembers(pool, asList(doc["self_nodes"]))
			pool = cp
		}
		p.pools = append(p.pools, pool)
	}
	p.poolVariants()
	for _, key := range []string{"front_groups", "exit_groups"} {
		for _, raw := range asList(doc[key]) {
			cfg := asMap(raw)
			prefix := exitPrefix
			if key == "front_groups" {
				prefix = frontPrefix
				if cfg["fast_recovery"] == true {
					if p.fastPaths == nil {
						p.fastPaths = map[string]bool{}
					}
					p.fastPaths[frontPrefix+asStr(cfg["id"])] = true
				}
			}
			p.extra = append(p.extra, p.pathGroup(nil, prefix+asStr(cfg["id"]), cfg))
		}
	}
}

// Streaming and named groups share the same ordered candidates and
// explicit failure guard. Only YouTube may opt into a dedicated site test.
func (p *plan) pathGroup(m *model, name string, cfg map[string]any) group {
	g := group{name: name, typ: "fallback"}
	if cfg["fallback"] == "reject" || cfg["fallback"] == nil && cfg["fail_closed"] != false {
		g.proxies = []string{"REJECT"}
	}
	for _, item := range asList(cfg["members"]) {
		kind, ref, _ := strings.Cut(asStr(item), ":")
		var target string
		switch kind {
		case "node":
			target = p.nodeName(ref)
		case "pool":
			target = poolGroupPrefix + ref
		case "sub":
			id, r, region := strings.Cut(ref, ":")
			target = subGroupPrefix + id
			if region && regionRow(r) >= 0 {
				target = regionGroup(r, id)
				if name == gYouTube && cfg["service_probe"] == true {
					target = youtubeRegionGroup(r, id)
					m.addGroup(group{name: target, typ: "fallback", use: []string{providerPrefix + id}})
				}
			}
			if m != nil {
				m.guardProvider(target)
			}
		}
		g.proxies = append(g.proxies, target)
	}
	switch {
	case cfg["fallback"] == "standard":
		g.proxies = append(g.proxies, gStd)
	case cfg["fallback"] == "direct":
		g.proxies = append(g.proxies, "DIRECT")
	case cfg["fail_closed"] == false:
		g.proxies = append(g.proxies, gProxies)
	}
	return g
}

// A region filter with no matches must never become an implicit DIRECT.
func (m *model) guardProvider(name string) {
	if i, ok := m.gidx[name]; ok && len(m.groups[i].use) > 0 {
		m.groups[i].emptyFallback = "REJECT"
	}
}

func (p *plan) roleRegion(role, region string) string {
	name := rolePrefix + role + "-" + region
	for _, g := range p.extra {
		if g.name == name {
			return name
		}
	}
	g := group{name: name, typ: "fallback", proxies: []string{"REJECT"}}
	for _, s := range p.subs {
		if s.role == role {
			g.proxies = append(g.proxies, regionGroup(region, s.id))
		}
	}
	p.extra = append(p.extra, g)
	return name
}

func (p *plan) addPaths(m *model) {
	for _, g := range p.extra {
		for _, s := range g.proxies {
			m.guardProvider(s)
			if p.fastPaths[s] && strings.HasPrefix(g.name, exitPrefix) {
				p.fastPaths[g.name] = true
			}
		}
		m.addGroup(g)
	}
}

// These groups are NOT part of F. Only the exact declared dialers may
// point here. A node in a first hop must itself have no dialer.
func (c *checker) paths() {
	for _, g := range c.m.groups {
		if !customPath(g.name) {
			continue
		}
		want, ok := c.exp.paths[g.name]
		if !ok || g.typ != "fallback" || len(g.use) > 0 || !slices.Equal(want, g.proxies) {
			c.add("path_shape", sevFail, "groups."+g.name)
			continue
		}
		if !firstHop(g.name) {
			continue
		}
		for _, x := range g.proxies {
			if x == "DIRECT" || x == "REJECT" || x == gStd {
				continue
			}
			if i, found := c.m.pidx[x]; found {
				if c.m.proxies[i].dialer == "" && strings.Contains(x, "-Self-Direct-") {
					continue
				}
			} else if i, found := c.m.gidx[x]; found {
				s := c.m.groups[i]
				id := regionGroupID(x)
				if strings.HasPrefix(x, subGroupPrefix) {
					id = strings.TrimPrefix(x, subGroupPrefix)
				}
				if id != "" && len(s.use) == 1 && s.use[0] == providerPrefix+id && len(s.proxies) == 0 && s.emptyFallback == "REJECT" {
					continue
				}
			}
			c.add("nested_front", sevFail, "groups."+g.name)
		}
	}
	for name := range c.exp.paths {
		if _, ok := c.m.gidx[name]; !ok {
			c.add("path_missing", sevFail, "groups."+name)
		}
	}
	for _, n := range c.m.proxies {
		if want := c.exp.dialers[n.name]; (firstHop(n.dialer) || want != "") && n.dialer != want {
			c.add("path_dialer", sevFail, "proxies."+n.name)
		}
	}
}
