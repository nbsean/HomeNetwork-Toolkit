// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// A delay check can update health. It cannot select, release a pin or
// reconfigure a proxy. Only an actual positive core result counts.
func recoveryCheck(name string, get func(string) []byte) string {
	raw := get(compiler.RecoveryDelayPath(name))
	switch string(raw) {
	case "timeout":
		return "timeout"
	case "failed":
		return "landing"
	}
	var d struct{ Delay int }
	if json.Unmarshal(raw, &d) == nil && d.Delay > 0 {
		return "checked"
	}
	return "unconfirmed"
}

// Resolve one verified hop on demand. Never guess a Smart member. A virtual
// selection is sufficient only when all landings use the exact same front.
func poolFront(idx *compiler.ReviewIndex, name string, get func(string) []byte) (string, bool) {
	var p proxyStats
	if readProxy(get, name, &p) != nil || p.Fixed != "" || !poolMatches(idx, name, &p) {
		return "", false
	}
	switch strings.ToLower(p.Type) {
	case "fallback", "urltest", "smart":
	default:
		return "", false
	}
	if slices.Contains(p.All, p.Now) {
		return idx.Fronts[p.Now], true
	}
	if !strings.EqualFold(p.Type, "smart") || !smartMarker(&p) {
		return "", false
	}
	group := idx.Fronts[p.All[0]]
	for _, n := range p.All[1:] {
		if idx.Fronts[n] != group {
			return "", true
		}
	}
	return group, true
}

// An explicitly rejected custom front cannot carry even a pool health
// check. Repair the declared candidate first. Standard fallback can still
// dial through a Smart subscription with stale health, so try the pool
// first and only revisit that subscription after a failed pool attempt.
func checkDependency(idx *compiler.ReviewIndex, c mediaCandidate, get func(string) []byte) (string, bool) {
	if len(idx.RecoveryFronts) == 0 {
		return "", false
	}
	group, ok := poolFront(idx, c.member, get)
	if !ok {
		return "unconfirmed", true
	}
	order := idx.RecoveryFronts[group]
	if len(order) == 0 {
		return "", false
	}
	read := func() string {
		var f proxyStats
		if readProxy(get, group, &f) != nil || !strings.EqualFold(f.Type, "fallback") ||
			!slices.Equal(order, f.All) || !slices.Contains(order, f.Now) {
			return ""
		}
		if f.Fixed != "" {
			if f.Now == "REJECT" {
				return ""
			}
			// A pin on a usable route is respected by the pool check.
			return "pinned"
		}
		return f.Now
	}
	current := read()
	if current == "" {
		return "unconfirmed", true
	}
	blocked := current == "REJECT"
	target := current
	if blocked {
		if order[0] != "REJECT" || len(order) < 2 || c.budget.Pending != 0 || len(idx.FastFronts[group]) != 0 {
			return "front", true
		}
		target = order[1+c.budget.Tried%(len(order)-1)]
	} else if c.budget.Tried != 1 || c.budget.Pending != 0 || idx.Subscriptions[current] == "" || len(idx.FastFronts[group]) != 0 {
		return "", false
	}
	if idx.Subscriptions[target] != "" {
		var sub proxyStats
		if readProxy(get, target, &sub) != nil || sub.Fixed != "" || len(sub.All) == 0 ||
			(!strings.EqualFold(sub.Type, "smart") && !strings.EqualFold(sub.Type, "urltest")) ||
			(!slices.Contains(sub.All, sub.Now) && !(strings.EqualFold(sub.Type, "smart") && smartMarker(&sub))) ||
			slices.Contains(sub.All, "REJECT") || slices.Contains(sub.All, "DIRECT") {
			return "unconfirmed", true
		}
		if !blocked && (sub.Alive == nil || *sub.Alive) {
			return "", false
		}
	} else if idx.Nodes[target] == "" || idx.Fronts[target] != "" {
		return "unconfirmed", true
	}
	var fresh proxyStats
	if readProxy(get, c.group, &fresh) != nil || !strings.EqualFold(fresh.Type, "fallback") || fresh.Fixed != "" ||
		fresh.Now != c.selected || !slices.Equal(fresh.All, c.all) || read() != current {
		return "unconfirmed", true
	}
	switch recoveryCheck(target, get) {
	case "checked":
		return "front_ok", true
	case "timeout":
		return "front_timeout", true
	}
	if blocked {
		return "front", true
	}
	return "unconfirmed", true
}
