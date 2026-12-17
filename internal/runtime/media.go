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
	// Previous observed transition in this generation. Never an outage start.
	Previous int64  `json:"previous,omitempty"`
	To       string `json:"to"`
	From     string `json:"from,omitempty"`
	At       int64  `json:"at,omitempty"`
	Retry    bool   `json:"retry,omitempty"`
	Recheck  string `json:"recheck,omitempty"`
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

// Validate the effective ordered selector before any probe or pin change.
func mediaOrder(idx *compiler.ReviewIndex, p proxyStats, cfg map[string]any, sensitive bool) []string {
	members, _ := cfg["members"].([]any)
	if sensitive {
		members, _ = cfg["pools"].([]any)
	}
	if len(members) == 0 || !strings.EqualFold(p.Type, "fallback") || len(p.All) != len(members)+1 || !slices.Contains(p.All, p.Now) {
		return nil
	}
	order := p.All
	if cfg["fail_closed"] == true || sensitive && cfg["fail_closed"] != false {
		if order[0] != "REJECT" {
			return nil
		}
		order = order[1:]
	} else {
		if idx.Targets[order[len(order)-1]] != "PROXY" {
			return nil
		}
		order = order[:len(order)-1]
	}
	valid := true
	for i, s := range order {
		ref := mediaRef(idx, s)
		if sensitive {
			ref = idx.Pools[s]
		}
		if ref == "" || ref != members[i] {
			valid = false
			break
		}
	}
	if !valid {
		return nil
	}
	return order
}

// Only obsolete pins on the three generated media selectors are removable.
// Re-read immediately before the DELETE and check the resulting state.
func ReleaseMediaPin(idx compiler.ReviewIndex, key string, cfg map[string]any, get func(string) []byte, remove func(string) bool) bool {
	if !MediaTarget(key) {
		return false
	}
	for name, target := range idx.Targets {
		if target != key {
			continue
		}
		var p, fresh, after proxyStats
		if readProxy(get, name, &p) != nil || p.Fixed == "" || slices.Contains(p.All, p.Fixed) || mediaOrder(&idx, p, cfg, false) == nil {
			return false
		}
		if readProxy(get, name, &fresh) != nil || fresh.Fixed != p.Fixed || fresh.Now != p.Now || fresh.Type != p.Type || !slices.Equal(fresh.All, p.All) {
			return false
		}
		return remove(name) && readProxy(get, name, &after) == nil && after.Fixed == "" && after.Type == p.Type && slices.Equal(after.All, p.All) && slices.Contains(after.All, after.Now)
	}
	return false
}

// A saved draft, selector or unrelated controller must not trigger cleanup.
// The complete ordered fallback including its guard must match.
// During a front handoff, keep observing selections and DNS but leave
// due probes uncharged for the next pass with a fresh controller deadline.
func ObserveMedia(idx compiler.ReviewIndex, deferProbe bool, exits map[string]any, events map[string]MediaEvent, budgets map[string]MediaBudget, now int64, get func(string) []byte, closeOne func(string) bool) bool {
	changed := false
	var dns dnsSnapshot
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
			if cfg["fast_recovery"] != true {
				continue
			}
			members, _ = cfg["pools"].([]any)
		}
		if len(members) == 0 {
			continue
		}
		var p proxyStats
		if readProxy(get, name, &p) != nil || p.Fixed != "" {
			continue
		}
		if p.Now != "REJECT" && (p.Alive == nil || !*p.Alive) {
			continue
		}
		order := mediaOrder(&idx, p, cfg, sensitive)
		if order == nil {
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
			} else if !deferProbe && b.Tried >= 0 && b.Tried <= 4 {
				member := order[b.Tried%n]
				ready := b.Due <= now && (b.Tried < 4 || sensitive && (b.Pending == 1 || old.Recheck == "timeout_retry" || old.Recheck == "front_timeout_retry"))
				// A weak preset may not recheck a stale parent for ten minutes.
				// Existing local evidence can advance a retry, or authorize one
				// final check after backoff. Never probe individual nodes here.
				if !ready && sensitive && idx.Weak && b.Tried > 0 && b.Seen > 0 && b.Pending == 0 {
					member = order[0]
					ready = recoveredLanding(&idx, member, b.Seen, now, get)
				}
				if ready {
					c := mediaCandidate{group: name, key: key, member: member, selected: p.Now, all: p.All, site: !sensitive && cfg["service_probe"] == true, budget: b}
					due = append(due, c)
					if candidate.key == "" || b.Due < candidate.budget.Due || b.Due == candidate.budget.Due && key < candidate.key {
						candidate = c
					}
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
				if old.At > 0 && old.At < now && old.From != "" {
					next.Previous = old.At
				}
			}
		}
		expected := p.Now
		if sensitive {
			expected = idx.Pools[p.Now]
		}
		if expected != "" {
			_, ok := reconnect(idx, key, expected, get, closeOne, &dns)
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
		result, front := "", false
		if c.key == "AI" || c.key == "HQ_IP" {
			result, front = checkDependency(&idx, c, get)
		}
		if result == "" {
			result = checkMember(c, get)
		}
		// The core shares a member's health for identical probe URLs. Charge
		// each matching budget once. A site-specific result is never shared.
		for _, peer := range due {
			if peer.key != c.key && (c.site || peer.site || c.member != peer.member) {
				continue
			}
			sensitive := peer.key == "AI" || peer.key == "HQ_IP"
			if front && !sensitive {
				continue
			}
			b := peer.budget
			e := events[peer.key]
			last := e.Recheck
			e.Recheck = result
			if sensitive {
				b.Seen = now
			}
			if result == "front_ok" {
				// One fresh worker to check the same pool. Do not let a
				// flickering front create a chain of uncharged attempts.
				b.Pending, b.Due = 1, now
			} else {
				b.Pending = 0
				b.Tried++
				b.Due = now + int64(6<<(b.Tried-1))
				if sensitive && b.Tried == 4 && result == last && (result == "timeout" || result == "front_timeout") {
					b.Due, e.Recheck = now+12, result+"_retry"
				}
			}
			budgets[peer.key] = b
			events[peer.key] = e
		}
		changed = true
	}
	return changed
}

// Trust only a newer positive sample of the verified selected child.
// A manual pin, an ambiguous Smart selection or an old sample cannot wake a pool.
func recoveredLanding(idx *compiler.ReviewIndex, name string, after, now int64, get func(string) []byte) bool {
	var pool, node proxyStats
	if readProxy(get, name, &pool) != nil || pool.Fixed != "" || pool.Alive == nil || *pool.Alive ||
		!poolMatches(idx, name, &pool) || !slices.Contains(pool.All, pool.Now) {
		return false
	}
	switch strings.ToLower(pool.Type) {
	case "fallback", "urltest", "smart":
	default:
		return false
	}
	if pool.checkedAt() == 0 || readProxy(get, pool.Now, &node) != nil || node.Alive == nil || !*node.Alive || len(node.History) == 0 {
		return false
	}
	at := node.checkedAt()
	return node.History[len(node.History)-1].Delay > 0 && at > max(after, pool.checkedAt()) && at <= now && now-at <= 30
}

// Only ask the core to update latency, never force a selector or unblock
// traffic. The next observation sees the core's decision and cleans old DNS.
func checkMember(c mediaCandidate, get func(string) []byte) string {
	if c.key == "AI" || c.key == "HQ_IP" {
		return recoveryCheck(c.member, get)
	}
	test := func(site bool) bool {
		path := compiler.MediaDelayPath(c.group, c.member, site)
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
