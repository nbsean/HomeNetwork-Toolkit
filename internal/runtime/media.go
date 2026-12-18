// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"slices"
	"strings"
	"time"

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
	if dailyTarget(idx, name) {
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
	Pending int `json:",omitempty"`
	// One landing check moved into the next serial worker. A previous
	// path's cached health must not discharge it.
	Refresh bool   `json:"f,omitempty"`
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
	fast               bool // explicit fast_recovery on a sensitive or named group
	site               bool
	wake               string // verified child of a failed landing, this pass only
	budget             MediaBudget
}

func mediaMembers(cfg map[string]any, sensitive bool) []any {
	field := "members"
	if sensitive {
		field = "pools"
	}
	members, _ := cfg[field].([]any)
	return members
}

// Validate the effective ordered selector before any probe or pin change.
func mediaOrder(idx *compiler.ReviewIndex, p *proxyStats, cfg map[string]any, sensitive bool) []string {
	members := mediaMembers(cfg, sensitive)
	if len(members) == 0 || len(p.All) != len(members)+1 || !p.selectedFallback() {
		return nil
	}
	order := p.All
	if cfg["fail_closed"] == true || sensitive && cfg["fail_closed"] != false {
		if order[0] != "REJECT" {
			return nil
		}
		order = order[1:]
	} else {
		if !dailyTarget(idx, order[len(order)-1]) {
			return nil
		}
		order = order[:len(order)-1]
	}
	for i, s := range order {
		var ref string
		if sensitive {
			ref = idx.Pools[s]
		} else {
			ref = mediaRef(idx, s)
		}
		if ref == "" || ref != members[i] {
			return nil
		}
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
		if readProxy(get, name, &p) != nil || p.Fixed == "" || slices.Contains(p.All, p.Fixed) || mediaOrder(&idx, &p, cfg, false) == nil {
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
func ObserveMedia(idx compiler.ReviewIndex, watch *FlowWatch, deferProbe bool, exits map[string]any, events map[string]MediaEvent, budgets map[string]MediaBudget, now int64, get func(string) []byte, closeOne func(string) bool) bool {
	changed := false
	var dns dnsSnapshot
	if watch != nil && !deferProbe {
		dns.ready = watch.Ready
	}
	var candidate mediaCandidate
	var due, active []mediaCandidate
	var samples map[string]landingSignal
	for name, key := range idx.Targets {
		sensitive := sensitiveTarget(key)
		custom := !sensitive && !MediaTarget(key)
		if custom && !slices.Contains(idx.FastExits, key) {
			continue
		}
		fast := sensitive || custom
		cfg, _ := exits[strings.ToLower(key)].(map[string]any)
		if fast && cfg["fast_recovery"] != true || len(mediaMembers(cfg, sensitive)) == 0 {
			continue
		}
		var p recoveryGroup
		site := !fast && cfg["service_probe"] == true
		if readProxy(get, name, &p) != nil || p.Fixed != "" || !p.matches(name, site) {
			continue
		}
		if p.Now != "REJECT" && !p.online() {
			continue
		}
		order := mediaOrder(&idx, &p.proxyStats, cfg, sensitive)
		if order == nil || custom && !slices.Equal(idx.FlowParents[name], p.All) {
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
				if watch != nil && !deferProbe && !exists && !old.Retry && old.To == to && idx.Pools[p.Now] != "" {
					active = append(active, mediaCandidate{group: name, key: key, member: p.Now, selected: p.Now, all: p.All, site: site})
				}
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
				ready := b.Due <= now && (b.Tried < 4 || fast && (b.Pending == 1 || old.Recheck == "timeout_retry" || old.Recheck == "front_timeout_retry"))
				// Reuse one local observation for a shared pool. A normal
				// first retry always waits six seconds. Only a newer child
				// result may spend a subsequent slot during backoff.
				var wake string
				if !ready && fast && b.Tried > 0 && b.Seen > 0 && b.Pending == 0 && idx.Pools[order[0]] != "" {
					member = order[0]
					sample, found := samples[member]
					if !found {
						if samples == nil {
							samples = make(map[string]landingSignal)
						}
						sample = landingEvidence(&idx, member, "", now, get)
						samples[member] = sample
					}
					if sample.at > b.Seen {
						wake, ready = sample.node, true
					}
				}
				if ready {
					c := mediaCandidate{wake: wake, group: name, key: key, member: member, selected: p.Now, all: p.All, fast: fast, site: site, budget: b}
					due = append(due, c)
					// Keep a same-tick generic media check from consuming a
					// named exit's retry before its front has been verified.
					first := fast && !candidate.fast || fast == candidate.fast && key < candidate.key
					if candidate.key == "" || b.Due < candidate.budget.Due || b.Due == candidate.budget.Due && first {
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
		if closeOne != nil {
			_, ok := reconnect(idx, key, p.Now, get, closeOne, &dns, nil, p.All...)
			next.Retry = !ok
		}
		if next != old {
			events[key] = next
			changed = true
		}
	}
	// active contains only stable, unpinned primary selections. A different
	// group changing its guard must not discard those consecutive samples.
	// A due probe or front handoff still owns the worker exclusively.
	if candidate.key != "" || deferProbe || changed && !dns.loaded {
		active = nil
	}
	changed = watch.observe(&idx, active, events, now, get, &dns) || changed
	if candidate.key != "" {
		c := candidate
		// A stale child may only request its own pool, never a front
		// repair. Respect the existing handoff when a front is down.
		if c.wake != "" && !confirmedLanding(&idx, c, now, get) {
			return changed
		}
		// Validate peers before the probe. A successful probe can
		// itself switch the other parent back to the shared pool.
		shared := due[:0]
		for _, peer := range due {
			if peer.key != c.key && !c.site && !peer.site && c.member == peer.member && currentCandidate(peer, get) {
				shared = append(shared, peer)
			}
		}
		if !currentCandidate(c, get) {
			return changed
		}
		result, front := "", false
		if c.wake == "" && c.fast {
			result, front = checkDependency(&idx, c, get)
		}
		if result == "" {
			result = checkMember(c, get)
		}
		for _, peer := range append(shared, c) {
			if front && (!peer.fast || peer.wake != "") {
				continue
			}
			b := peer.budget
			e := events[peer.key]
			last := e.Recheck
			e.Recheck = result
			if peer.fast {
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
				if peer.fast && b.Tried == 4 && result == last && (result == "timeout" || result == "front_timeout") {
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

// Only ask the core to update latency, never force a selector or unblock
// traffic. The next observation sees the core's decision and cleans old DNS.
func checkMember(c mediaCandidate, get func(string) []byte) string {
	if c.fast {
		return recoveryCheck(c.member, get)
	}
	test := func(site bool) bool {
		path := compiler.MediaDelayPath(c.group, c.member, site)
		url, _ := compiler.MediaProbeTarget(c.group, site)
		started := time.Now()
		return path != "" && verifiedDelay(c.member, url, get(path), started, get)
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
