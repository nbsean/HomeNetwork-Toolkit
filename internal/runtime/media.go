// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// Only validated references are recorded. Never persist controller names,
// endpoints, raw responses, individual connection IDs or DNS requests.
type MediaEvent struct {
	To      string `json:"to"`
	From    string `json:"from,omitempty"`
	At      int64  `json:"at,omitempty"`
	Retry   bool   `json:"retry,omitempty"`
	Recheck string `json:"recheck,omitempty"`
}

func mediaRef(idx *compiler.ReviewIndex, name string) string {
	if name == "REJECT" {
		return name
	}
	if idx.Targets[name] == "PROXY" {
		return "PROXY"
	}
	if id := idx.Pools[name]; id != "" {
		return "pool:" + id
	}
	return idx.Subscriptions[name]
}

// Per-outage budget, separate from public switch history and DNS retries.
// Stored only in the generation-scoped RAM snapshot.
type MediaBudget struct {
	Due     int64
	Tried   int
	Pending int    `json:",omitempty"`
	Suspect string `json:",omitempty"`
	Other   uint64 `json:"v,omitempty"`
	Water   uint64 `json:"w,omitempty"`
	Quiet   uint64 `json:"q,omitempty"`
	Switch  string `json:"to,omitempty"`
	Seen    int64  `json:"s,omitempty"`
	// A fresh failure can authorize one local check of both members.
	DirectBy  int64  `json:"d,omitempty"`
	ResumeDue int64  `json:"r,omitempty"` // Original deadline while a single outage check is pending.
	Blocked   string `json:"b,omitempty"` // Verified landing while both members are down.
}

type mediaCandidate struct {
	group, key, member string
	selected           string
	all                []string
	site               bool
	budget             MediaBudget
}

// A saved draft, selector or unrelated controller must not trigger cleanup.
// The complete ordered fallback including its guard must match.
// During a front handoff, keep observing selections and DNS but leave
// due probes uncharged for the next pass with a fresh controller deadline.
func ObserveMedia(idx compiler.ReviewIndex, deferProbe bool, exits map[string]any, events map[string]MediaEvent, budgets map[string]MediaBudget, now int64, get func(string) []byte, closeOne func(string) bool) bool {
	changed := false
	var candidate mediaCandidate
	var due []mediaCandidate
	for name, key := range idx.Targets {
		sensitive := key == "AI" || key == "HQ_IP"
		if !sensitive && !MediaTarget(key) {
			continue
		}
		cfg, _ := exits[strings.ToLower(key)].(map[string]any)
		members, _ := cfg["members"].([]any)
		if sensitive {
			if idx.Weak || cfg["fast_recovery"] != true {
				continue
			}
			members, _ = cfg["pools"].([]any)
		}
		if len(members) == 0 {
			continue
		}
		var p proxyStats
		if readProxy(get, name, &p) != nil || p.Fixed != "" || !strings.EqualFold(p.Type, "fallback") || len(p.All) != len(members)+1 || !slices.Contains(p.All, p.Now) {
			continue
		}
		if p.Now != "REJECT" && (p.Alive == nil || !*p.Alive) {
			continue
		}
		order := p.All
		if cfg["fail_closed"] == true || sensitive && cfg["fail_closed"] != false {
			if order[0] != "REJECT" {
				continue
			}
			order = order[1:]
		} else {
			if idx.Targets[order[len(order)-1]] != "PROXY" {
				continue
			}
			order = order[:len(order)-1]
		}
		valid := true
		for i, s := range order {
			ref := mediaRef(&idx, s)
			if sensitive {
				ref = idx.Pools[s]
			}
			if ref == "" || ref != members[i] {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		old := events[key]
		to := mediaRef(&idx, p.Now)
		if to == "" {
			continue
		}
		if budgets != nil {
			n := slices.Index(order, p.Now)
			if n < 0 {
				n = len(order)
			}
			b, exists := budgets[key]
			if n == 0 {
				if exists {
					delete(budgets, key)
					changed = true
				}
			} else if !exists || old.To != "" && old.To != to {
				// Wait for a second observation before sending any extra traffic.
				budgets[key] = MediaBudget{Due: now + 6}
				changed = true
			} else if !deferProbe && b.Tried >= 0 && b.Tried < 4 && b.Due <= now {
				c := mediaCandidate{group: name, key: key, member: order[b.Tried%n], selected: p.Now, all: p.All, site: !sensitive && cfg["service_probe"] == true, budget: b}
				due = append(due, c)
				if candidate.key == "" || b.Due < candidate.budget.Due || b.Due == candidate.budget.Due && key < candidate.key {
					candidate = c
				}
			}
		}
		if old.To == to && !old.Retry {
			continue
		}
		next := old
		if old.To != to {
			next = MediaEvent{To: to, From: old.To}
			if old.To != "" {
				next.At = now
			}
		}
		expected := p.Now
		if sensitive {
			expected = idx.Pools[p.Now]
		}
		if expected != "" {
			_, ok := reconnect(idx, key, expected, get, closeOne)
			next.Retry = !ok
		}
		if next != old {
			events[key] = next
			changed = true
		}
	}
	if candidate.key != "" {
		c := candidate
		// DNS cleanup and other group reads may have taken time. Never
		// charge a retry or issue probes on a changed selection.
		var fresh proxyStats
		if readProxy(get, c.group, &fresh) != nil ||
			fresh.Fixed != "" || !strings.EqualFold(fresh.Type, "fallback") || fresh.Now != c.selected || !slices.Equal(fresh.All, c.all) {
			return changed
		}
		result := checkMember(c, get)
		// The core shares a member's health for identical probe URLs. Charge
		// each matching budget once. A site-specific result is never shared.
		for _, peer := range due {
			if peer.key != c.key && (c.site || peer.site || c.member != peer.member) {
				continue
			}
			b := peer.budget
			b.Tried++
			b.Due = now + int64(6<<(b.Tried-1))
			budgets[peer.key] = b
			e := events[peer.key]
			e.Recheck = result
			events[peer.key] = e
		}
		changed = true
	}
	return changed
}

// Only ask the core to update latency, never force a selector or unblock
// traffic. The next observation sees the core's decision and cleans old DNS.
func checkMember(c mediaCandidate, get func(string) []byte) string {
	test := func(site bool) bool {
		path := compiler.MediaDelayPath(c.group, c.member, site)
		if c.key == "AI" || c.key == "HQ_IP" {
			path = compiler.RecoveryDelayPath(c.member)
		}
		var d struct{ Delay int }
		return path != "" && json.Unmarshal(get(path), &d) == nil && d.Delay > 0
	}
	// After a failed round refresh the candidate's basic health before
	// rechecking the real site. A generic success alone never counts as
	// site recovery. At most two bounded requests per worker invocation.
	warm := c.site && c.budget.Tried > 0
	connected := warm && test(false)
	if test(c.site) {
		return "checked"
	}
	if c.site && (connected || !warm && test(false)) {
		return "site"
	}
	return "unconfirmed"
}
