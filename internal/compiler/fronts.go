// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

// A pool-specific route is a derived proxy with the original credential
// reference. No credential or extra node is persisted. "~" is outside
// both the node ID grammar and the label alphabet.
func poolFront(pool map[string]any) string {
	if id := asStr(pool["front_group"]); id != "" {
		return frontPrefix + id
	}
	return asStr(pool["front"])
}
func poolMember(pool map[string]any, id string, nodes []selfNode) string {
	role := poolFront(pool)
	if role == "" {
		return id
	}
	for _, n := range nodes {
		if n.id == id {
			if role == n.dialer || role == "standard" && n.dialer == gStd || role == "low_cost" && n.dialer == gLow || role == "direct" && n.mode == "direct" {
				return id
			}
			return id + "~" + role
		}
	}
	return id
}

func (p *plan) poolVariants() {
	for _, pool := range p.pools {
		role := poolFront(pool)
		if role == "" {
			continue
		}
		for _, x := range asList(pool["members"]) {
			id := asStr(x)
			key := poolMember(pool, id, p.nodes)
			if key == id || p.nodeName(key) != "" {
				continue
			}
			for _, src := range p.nodes {
				if src.id != id {
					continue
				}
				src.id = key
				src.mode, src.dialer = "relay", gStd
				if firstHop(role) {
					src.dialer = role
				}
				switch role {
				case "low_cost":
					src.dialer = gLow
				case "low_cost_only":
					src.dialer = gLowOnly
				case "direct":
					src.mode, src.dialer = "direct", ""
				}
				src.name = selfBase(src.region, src.mode) + key
				p.nodes = append(p.nodes, src)
				break
			}
		}
	}
}

// Only pools explicitly opting out share the guarded front. Ordinary
// low-cost nodes retain their original dialer, even on the same server.
func (p *plan) strictFront() []string {
	for _, pool := range p.pools {
		if pool["front"] == "low_cost_only" {
			names := []string{"REJECT"}
			for _, s := range p.subs {
				if s.role == "low_cost" {
					names = append(names, subGroupPrefix+s.id)
				}
			}
			return names
		}
	}
	return nil
}
