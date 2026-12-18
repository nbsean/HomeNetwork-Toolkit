// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// A delay check can update health. It cannot select, release a pin or
// reconfigure a proxy. Only an actual positive core result counts.
func recoveryCheck(name string, get func(string) []byte) string {
	started := time.Now()
	raw := get(compiler.RecoveryDelayPath(name))
	switch string(raw) {
	case "timeout":
		return "timeout"
	case "failed":
		return "landing"
	}
	if verifiedDelay(name, compiler.RecoveryProbeURL, raw, started, get) {
		return "checked"
	}
	return "unconfirmed"
}

func positiveDelay(raw []byte) int {
	var d struct{ Delay int }
	if json.Unmarshal(raw, &d) != nil || d.Delay <= 0 {
		return 0
	}
	return d.Delay
}

func verifiedDelay(name, url string, raw []byte, started time.Time, get func(string) []byte) bool {
	delay := positiveDelay(raw)
	if delay == 0 {
		return false
	}
	// A positive HTTP timing can still have failed expected=204.
	// Require the fresh result for this exact URL, not overall alive.
	var after recoverySample
	if readProxy(get, name, &after) == nil && after.Fixed == "" {
		at, ms := after.result(url, false)
		if ms == delay && !at.Before(started) && !at.After(time.Now()) {
			return true
		}
	}
	return false
}

// Resolve one verified hop on demand. Never guess a Smart member. A virtual
// selection is sufficient only when all landings use the exact same front.
func poolFront(idx *compiler.ReviewIndex, name string, get func(string) []byte) (string, bool) {
	var p recoveryGroup
	if readProxy(get, name, &p) != nil {
		return "", false
	}
	choices := p.landingChoices(idx, name)
	if len(choices) == 0 {
		return "", false
	}
	group := idx.Fronts[choices[0]]
	for _, n := range choices[1:] {
		if idx.Fronts[n] != group {
			return "", true
		}
	}
	return group, true
}

// Subscription paths may be first hops or direct members of a named exit.
// A region with no members (including a synthetic REJECT) is not probeable.
func (sub *proxyStats) probeable() bool {
	return sub.Fixed == "" && len(sub.All) > 0 &&
		(strings.EqualFold(sub.Type, "smart") || strings.EqualFold(sub.Type, "urltest")) &&
		(slices.Contains(sub.All, sub.Now) || strings.EqualFold(sub.Type, "smart") && smartMarker(sub)) &&
		!slices.Contains(sub.All, "REJECT") && !slices.Contains(sub.All, "DIRECT")
}

// An explicitly rejected custom front cannot carry even a pool health
// check. Repair the declared candidate first. Standard fallback can still
// dial through a Smart subscription with stale health, so try the pool
// first and only revisit that subscription after a failed pool attempt.
func checkDependency(idx *compiler.ReviewIndex, c mediaCandidate, get func(string) []byte) (string, bool) {
	if idx.Subscriptions[c.member] != "" {
		var sub recoveryGroup
		if readProxy(get, c.member, &sub) != nil || !sub.probeable() || !sub.ordinary() || !currentCandidate(c, get) {
			return "unconfirmed", false
		}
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
		f := readFront(get, group, order)
		if f == nil {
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
		if readProxy(get, target, &sub) != nil || !sub.probeable() {
			return "unconfirmed", true
		}
		if !blocked && (sub.Alive == nil || *sub.Alive) {
			return "", false
		}
	} else if idx.Nodes[target] == "" || idx.Fronts[target] != "" {
		return "unconfirmed", true
	}
	var fresh proxyStats
	if readProxy(get, c.group, &fresh) != nil || !fresh.unchangedFallback(c.selected, c.all) || read() != current {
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
