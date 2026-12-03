package compiler

// B1 region-group pruning. The builder emits one url-test per (region,
// subscription) and one <R>-主备 fallback per region (N >= 2), but nothing
// routes through them except a relay node pinned by via.region. Unused
// groups only cost probes (and show up on the dashboard), so they are
// removed before the invariant checks.

// isRegionGroup: "<FLAG> <R>-<id>" or "<FLAG> <R>-主备".
func isRegionGroup(name string) bool {
	if regionGroupID(name) != "" {
		return true
	}
	for _, r := range regionTable {
		if name == r.flag+" "+r.code+backupSuffix {
			return true
		}
	}
	return false
}

// pruneRegionGroups removes every region group that is empty (no proxies
// and no use) or referenced by nothing: no main rule, no sub-rule, no
// proxies list of a kept group, no proxy's dialer-proxy. It repeats until
// a pass removes nothing (a <R>-主备 removed in one pass unpins its
// members for the next), so the result is a fixpoint. Groups are visited
// in model order and the kept order is preserved, so the output is
// deterministic. An empty group is also dropped from the proxies lists
// that named it; a dialer-proxy left dangling fails ref_unknown / I-3.
// It must run after the rules and sub-rules are set and before
// checkModel.
func (m *model) pruneRegionGroups() {
	for {
		refs := map[string]bool{}
		for _, r := range m.rules {
			refs[ruleTarget(r)] = true
		}
		for _, rs := range m.subRules {
			for _, r := range rs {
				refs[ruleTarget(r)] = true
			}
		}
		for _, p := range m.proxies {
			refs[p.dialer] = true
		}
		for _, g := range m.groups {
			for _, x := range g.proxies {
				if x != g.name {
					refs[x] = true
				}
			}
		}
		drop := map[string]bool{}
		for _, g := range m.groups {
			if isRegionGroup(g.name) && (len(g.proxies)+len(g.use) == 0 || !refs[g.name]) {
				drop[g.name] = true
			}
		}
		if len(drop) == 0 {
			return
		}
		kept := m.groups[:0]
		for _, g := range m.groups {
			if drop[g.name] {
				continue
			}
			ps := g.proxies[:0:0]
			for _, x := range g.proxies {
				if !drop[x] {
					ps = append(ps, x)
				}
			}
			g.proxies = ps
			kept = append(kept, g)
		}
		m.groups = kept
		m.gidx = make(map[string]int, len(kept))
		for i, g := range kept {
			m.gidx[g.name] = i
		}
	}
}
