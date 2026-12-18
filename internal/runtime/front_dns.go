// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// The controller exposes the front and the landing as separate connections.
// Only a validated change of the complete ordered fallback authorizes a
// refresh. Never use group or connection names supplied by a client.
func selectedFront(idx *compiler.ReviewIndex, group string, get func(string) []byte) string {
	p := readFront(get, group, idx.FastFronts[group])
	if p == nil || p.Fixed != "" || p.Now != "REJECT" && !p.online() {
		return ""
	}
	return idx.Paths[group][p.Now]
}

// FrontChecks describes the operations allowed by this worker's latest
// memory check. The zero value retains ordinary serial health checks.
type FrontChecks struct {
	Parallel, ShortRequests bool
}

// RAM state is scoped to the applied generation. The first observation
// establishes a baseline. Only one bounded DNS sweep per tick, even when
// several fronts switch at once. A retry keeps the original cutoff.
// Recheck requests a fresh worker after a front actually changes selection.
// The next pass revalidates every group and has its own controller deadline.
func ObserveFronts(idx compiler.ReviewIndex, checks FrontChecks, events map[string]MediaEvent, budgets map[string]MediaBudget, now int64, get func(string) []byte, closeOne func(string) bool) (changed, recheck, resumed bool) {
	// Use one snapshot and one close budget for the whole pass.
	// A rejected path often has no DNS sessions of its own.
	var dns dnsSnapshot
	left := maxDNSCloses
	round := frontRound{parallel: checks.Parallel && !idx.Weak, backup: checks.ShortRequests && !idx.Weak}
	// A retry on an already failed front can consume the entire serial
	// deadline. Finish due outage checks first. Ignore stale observations
	// so an unverifiable group cannot indefinitely block other fronts.
	var rejected, bypass string
	if !round.parallel {
		for group := range idx.FastFronts {
			key := idx.Paths[group][group]
			b := budgets[key]
			// Two serial retries can overlap. If a working bypass was just
			// rechecked while a rejected path became due, serve that due
			// retry before refreshing the bypass landing. Never advance
			// either timer or take a slot from an unconfirmed outage.
			if round.backup && len(idx.FastFronts) == 2 && b.Pending == 0 &&
				b.Due > 0 && b.Due >= now-12 && b.Due <= now+12 {
				switch events[key].To {
				case "REJECT":
					if b.Due <= now {
						rejected = group
					}
				case "DIRECT":
					if b.Tried > 0 && b.Due > now {
						bypass = group
					}
				}
			}
			// Give a fresh two-member failure one chance before a slow
			// retry on a front that has already switched.
			if round.backup && (b.DirectBy > 0 && b.DirectBy >= now && b.DirectBy <= now+12 ||
				b.Blocked != "" && b.Tried == 0 && b.Due <= now && now-b.Due <= 12) {
				round.rescue = true
			}
			if b.Suspect != "" && b.Tried < 2 && b.Due > 0 && now >= b.Due && now-b.Due <= 12 {
				round.urgent = true
				if b.Tried == 1 {
					round.confirm = true
					break
				}
			}
		}
	}
	var recoveredAt int64
	var onBypass, returned string
	tested := map[string]bool{}
	visit := func(group, to string, probeAt int64) {
		key := idx.Paths[group][group]
		if key == "" {
			return
		}
		old := events[key]
		b := budgets[key]
		if b.Refresh && (to == "" || !round.backup || old.At <= 0 || now < old.At || now-old.At > 12) {
			// Cancel just the one-off refresh. A pin or lost headroom
			// must not reset the independent front retry clock.
			b.Refresh, b.Pending = false, 0
			if b == (MediaBudget{}) {
				delete(budgets, key)
			} else {
				budgets[key] = b
			}
			changed = true
		}
		// A missing selection, a pin or lost headroom cancels only the
		// additional check. Keep the original retry and its backoff.
		if b.ResumeDue > 0 && (to == "" || !round.backup || b.ResumeDue <= now+6) {
			b.Due, b.ResumeDue = b.ResumeDue, 0
			budgets[key] = b
			changed = true
		}
		// Pins, unreadable selections and lost headroom invalidate a
		// short sample or handoff. Never leave its fast timer running.
		if b := budgets[key]; (b.Quiet != 0 || b.Switch != "") && (to == "" || !round.backup) ||
			to == "" && (b.DirectBy != 0 || b.Blocked != "") {
			delete(budgets, key)
			old.Recheck = ""
			events[key] = old
			changed = true
		}
		if to == "" {
			return
		}
		next := old
		if old.To != to {
			next = MediaEvent{To: to, At: now, Retry: old.To != ""}
		}
		if next.Retry && now-next.At > 60 {
			next.Retry = false
		}
		if next.Retry && left > 0 && closeOne != nil {
			ids, ok := dns.ids(&idx, get, func(c dnsCounter) bool {
				if c.front != group {
					return false
				}
				start, err := time.Parse(time.RFC3339Nano, c.start)
				return err == nil && start.Unix() < next.At
			})
			if ok && selectedFront(&idx, group, get) == to {
				n := min(left, len(ids))
				left -= n
				_, ok = closeDNS(ids[:n], closeOne)
				next.Retry = !ok || n < len(ids)
			}
		}
		// Only a verified return from rejection, not a delay response,
		// can wake a sibling from the same two-front outage.
		if round.backup && !round.parallel && len(idx.FastFronts) == 2 && len(idx.FrontPools[group]) == 1 && old.At > 0 {
			order := idx.FastFronts[group]
			if old.To == "REJECT" && to != old.To && len(order) == 2 && order[0] == "REJECT" && b.Tried >= 2 {
				recoveredAt = old.At
			}
			if old.To == "DIRECT" && old.To == to && directTail(&idx, group) {
				onBypass = key
			}
		}
		tried := budgets[key].Tried
		if frontWork(&idx, group, key, to, old, budgets, probeAt, tested, get, &next, &round) {
			changed = true
			// A delay response alone is not evidence of a new selection.
			// Coalesce simultaneous recoveries into one follow-up.
			// An already due rejection can be recorded and retried on
			// this same pass, before old.To catches up with the switch.
			if !round.parallel && !recheck && (old.To == to || to == "REJECT" && b.Switch == to) &&
				budgets[key].Tried > tried && budgets[key].Suspect == "" {
				actual := selectedFront(&idx, group, get)
				recheck = actual != "" && actual != to
				resumed = recheck && actual != "REJECT" && !idx.Weak
				if resumed && to == "REJECT" {
					returned = actual
				}
			}
		}
		if next != old {
			events[key] = next
			changed = true
		}
	}
	if round.backup && !round.parallel && len(idx.FastFronts) == 2 {
		// Read both initial selections from the same bounded sample.
		var a, b string
		for group := range idx.FastFronts {
			if a == "" {
				a = group
			} else {
				b = group
			}
		}
		x, y := selectedFront(&idx, a, get), selectedFront(&idx, b, get)
		oldA, oldB := events[idx.Paths[a][a]], events[idx.Paths[b][b]]
		paired := x != "" && y != "" && x != "REJECT" && y != "REJECT" && x != "DIRECT" && y != "DIRECT" &&
			len(idx.FrontPools[a]) == 1 && len(idx.FrontPools[b]) == 1 &&
			(oldA.To == "REJECT" && oldB.To == "DIRECT" || oldA.To == "DIRECT" && oldB.To == "REJECT")
		// Keep the rejected side first if due. If its retry is still
		// cooling down, do the returning peer's landing check first
		// and re-evaluate the saved deadline after that I/O.
		retryAt, peerAt := now, now
		settleFirst := false
		if paired && oldB.To == "REJECT" || rejected == b && bypass == a ||
			!paired && serialRecoveryPair(&idx, b, a, y, x, events, budgets, now) {
			a, b, x, y = b, a, y, x
		}
		if x == "REJECT" && !round.rescue && !round.urgent && events[idx.Paths[b][b]].To == "DIRECT" &&
			serialRecoveryPair(&idx, a, b, x, y, events, budgets, now) {
			if due := budgets[idx.Paths[a][a]].Due; due > now {
				retryAt = retryClock(now, due)
				if retryAt == now {
					settleFirst = true
					a, b, x, y = b, a, y, x
				}
			}
		}
		visit(a, x, retryAt)
		if settleFirst && !round.exhausted && len(tested) == 1 {
			peerAt = retryClock(now, budgets[idx.Paths[b][b]].Due)
		}
		// A successful retry can leave the actual exit on REJECT. If the
		// other route is already on a working bypass (or has just returned)
		// use the remaining serial slot for the blocked exit. Re-enter the
		// normal transition so DNS, the live pre-send check and accounting
		// are identical to a fresh observation. Never borrow a third slot.
		fill := returned != "" && left == maxDNSCloses && !round.exhausted && !round.urgent && !round.rescue && len(tested) == 1 &&
			x == "REJECT" && recoveryPair(&idx, a, b) && returned == idx.Paths[a][idx.FastFronts[a][1]] &&
			bypassTransition(&idx, b, y, events, budgets, now)
		if fill && y != "DIRECT" {
			visit(a, returned, now)
		}
		// A working bypass can become eligible for its first retry
		// during the other front's I/O. Prefer the real primary over a
		// refresh of the temporary route, never before its saved cutoff.
		round.checkBypass = fill && y == "DIRECT"
		visit(b, y, peerAt)
		if fill && !round.checkBypass && len(tested) == 2 || paired && round.exhausted && round.deferProbe && recoveryPair(&idx, a, b) {
			key := idx.Paths[b][b]
			if wait := budgets[key]; wait.Pending == 1 {
				wait.Refresh = true
				budgets[key] = wait
			}
		}
		// An exhausted serial slot left the other refresh pending. Use
		// the existing one-shot recovery handoff, not a new probe slot.
		if paired && round.exhausted && round.deferProbe && budgets[idx.Paths[b][b]].Pending > 0 {
			resumed = true
		}
	} else {
		for group := range idx.FastFronts {
			visit(group, selectedFront(&idx, group, get), now)
		}
	}
	if recoveredAt > 0 && onBypass != "" {
		b := budgets[onBypass]
		delta := events[onBypass].At - recoveredAt
		// Give a working bypass one independent check after its peer
		// returns. Never infer its health or advance the ordinary retry.
		if delta >= -15 && delta <= 15 && b.Tried >= 3 && b.Tried <= 5 && b.Pending == 0 && b.ResumeDue == 0 && b.Due > now+10 {
			wait := [...]int64{30, 48, 96}[b.Tried-3]
			if b.Due <= now+wait {
				b.ResumeDue, b.Due = b.Due, max(now+3, b.Due-wait+7)
				budgets[onBypass] = b
				changed = true
			}
		}
	}
	// Do not spend the same five-second deadline serially on two slow paths.
	// Only controller reads run together. The caller owns all state updates.
	if round.exhausted && len(round.jobs) > 0 {
		round.deferProbe = true
	} else if len(round.jobs) > 0 {
		var wg sync.WaitGroup
		for i := range round.jobs {
			c := &round.jobs[i]
			// Two landing refreshes already have independent slots. Read
			// each live selection immediately before its own request. Keep
			// all state changes and post-probe reads behind the barrier.
			if round.pairedLandings {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if selectedFront(&idx, c.group, get) == events[c.key].To {
						c.data = get(c.path)
						c.sent = true
					}
				}()
				continue
			}
			if selectedFront(&idx, c.group, get) != events[c.key].To {
				continue
			}
			if !round.parallel || len(round.jobs) == 1 {
				c.data = get(c.path)
				c.sent = true
				break
			}
			c.sent = true
			wg.Add(1)
			go func() { defer wg.Done(); c.data = get(c.path) }()
		}
		wg.Wait()
		for _, c := range round.jobs {
			if !c.sent {
				continue
			}
			b, next := budgets[c.key], events[c.key]
			actual := selectedFront(&idx, c.group, get)
			if actual == "" {
				continue
			}
			if c.refresh {
				recheck = recheck || actual != next.To
				// A delay reply cannot authorize a landing refresh. Only a
				// fresh selection of the configured primary after REJECT
				// can use the existing one-shot recovery handoff.
				order := idx.FastFronts[c.group]
				if round.backup && next.To == "REJECT" && len(order) == 2 && order[0] == "REJECT" &&
					actual != next.To && actual == idx.Paths[c.group][order[1]] {
					resumed = true
				}
				continue
			}
			if actual != next.To {
				b.resetStall(&next)
				if round.backup && (!round.parallel || actual == "REJECT") {
					// Carry the verified switch time, rounded up to avoid
					// moving the retry earlier than six full seconds.
					b.Switch, b.Due = actual, time.Now().Unix()+7
				}
				recheck = true
			} else if finishStall(&b, &next, now, c.data) {
				recheck = true
			} else if next.Recheck == "unconfirmed" && round.backup && directTail(&idx, c.group) {
				b.DirectBy = now + 12
				recheck = true
			}
			events[c.key] = next
			if b == (MediaBudget{}) {
				delete(budgets, c.key)
			} else {
				budgets[c.key] = b
			}
			changed = true
		}
	}
	return changed, recheck || round.deferProbe, resumed
}

type frontRound struct {
	parallel, urgent, confirm bool
	backup, rescue            bool
	pairedLandings            bool
	checkBypass               bool
	exhausted, deferProbe     bool
	streams                   streamSamples
	jobs                      []stallQuery
}
type stallQuery struct {
	group, key, path string
	data             []byte
	firstDue         int64 // serial first checks only, never persisted
	sent, refresh    bool
	deferToBypass    bool
}

// Queue only the pools using the effective dialer. A failure on one
// subscription must never expand into a sweep of all provider members.
func frontWork(idx *compiler.ReviewIndex, group, key, to string, previous MediaEvent, budgets map[string]MediaBudget, now int64, tested map[string]bool, get func(string) []byte, next *MediaEvent, round *frontRound) bool {
	if budgets == nil {
		return false
	}
	refs, order := idx.Paths[group], idx.FastFronts[group]
	if len(order) == 0 {
		return false
	}
	if order[0] == "REJECT" {
		order = order[1:]
	}
	n := 0
	for n < len(order) && refs[order[n]] != to {
		n++
	}
	if n == len(order) && to != "REJECT" {
		return false
	}
	before, exists := budgets[key]
	b := before
	pools := idx.FrontPools[group]
	if previous.To != to || before.Switch != "" {
		b = MediaBudget{}
	}
	if previous.To != to {
		// A hint only carries the clock, never the choice. Discard a
		// changed or stale handoff and revalidate before any retry.
		if n > 0 && before.Switch == to && before.Due > 0 && before.Due >= now-12 && before.Due <= now+7 {
			b.Due = max(now+1, before.Due)
			// A parallel worker starting in the same second has lost no
			// time. Keep its original six-second timer. Rounding the
			// handoff up must not add a seventh tick to that path.
			if round.parallel && to == "REJECT" && before.Due == now+7 {
				b.Due = now + 6
			}
			// When a worker was delayed past the full first-retry wait,
			// spend the already due slot now. probe still revalidates the
			// live selection, its headroom and the shared per-round limit.
			if to == "REJECT" && round.backup && before.Due <= now {
				b.Due = now
			}
		}
		if to != "REJECT" {
			b.Pending = len(pools)
		}
	}
	if b.Pending < 0 || b.Pending > len(pools) || b.Tried < 0 || b.Tried > 1<<30 {
		b = MediaBudget{}
	}
	// Only after both independent checks failed and the core did not
	// switch. Revalidate with a fresh worker before spending a retry.
	if b.DirectBy > 0 || b.Blocked != "" {
		id, until := b.Blocked, b.DirectBy
		b.DirectBy = 0
		if until > 0 && now <= until && until <= now+12 && b.Tried == 2 && next.Recheck == "unconfirmed" {
			id = b.Suspect
		}
		if !round.backup && b.Blocked != "" {
			// Disarm the repair without starting the two cross-checks
			// again when memory dips below the sampling threshold.
			b = MediaBudget{Suspect: b.Blocked, Tried: 2, Due: now + 90}
		} else if id != "" && n == 0 && round.backup && directTail(idx, group) {
			if down, up := blockedTail(idx, group, id, get); down {
				if b.Blocked == "" {
					b = MediaBudget{Blocked: id, Due: now}
				}
				// Retry only these two failed endpoints using the normal
				// backoff. This order is local to the probe scheduler.
				order, n = []string{"DIRECT", order[0]}, 2
			} else if b.Blocked != "" {
				b.resetStall(next)
				if up {
					b.Pending = len(pools)
				}
			}
		}
	}
	// When two different landings return through the same primary, their
	// admission reads can overlap. Both must agree. These two results are
	// local to this queue fill, never used as dispatch authorization.
	paired := round.parallel && round.backup && previous.To == "REJECT" && to != "REJECT" && n == 0 &&
		b.Pending == len(pools) && len(pools) >= 2 && len(tested) == 0 && pools[0] != pools[1]
	if paired {
		var wg sync.WaitGroup
		var peer string
		wg.Add(1)
		go func() {
			defer wg.Done()
			peer = selectedFront(idx, group, get)
		}()
		first := selectedFront(idx, group, get)
		wg.Wait()
		if first != to || peer != to {
			budgets[key] = b
			return true
		}
		round.pairedLandings = true
	}
	// Charge all affected fronts for a shared probe, otherwise the second
	// front retries the same member on the next tick despite the backoff.
	probe := func(name string) bool {
		if tested[name] {
			return true
		}
		if round.exhausted {
			round.deferProbe = true
			return false
		}
		if round.rescue && b.Blocked == "" || len(tested) >= 2 {
			return false
		}
		if round.urgent {
			// A recovered front can still have its landing on REJECT.
			// Allow that one already due refresh before another group's
			// first cross-check, never before a confirmed failure.
			if round.confirm || !round.backup || previous.To != "REJECT" || to == "REJECT" || b.Pending != 1 || len(pools) != 1 {
				return false
			}
			var p proxyStats
			if ok, _ := landingSelection(idx, group, name, &p, get); !ok || p.Alive == nil || *p.Alive {
				return false
			}
		}
		if !paired && selectedFront(idx, group, get) != to {
			return false
		}
		tested[name] = true
		path := compiler.RecoveryDelayPath(name)
		// Use the same two slots for recovery and stall checks. Reserve a
		// shared member only once, even if two fronts need it this tick.
		if round.parallel {
			round.jobs = append(round.jobs, stallQuery{group: group, key: key, path: path, refresh: true})
		} else {
			// Leave a fresh deadline for the next serial request if this
			// one has consumed the spare time around a 3.5s check.
			started := time.Now()
			get(path)
			round.exhausted = time.Since(started) >= time.Second
		}
		return true
	}
	// Read the current clock only for the same validated, independent
	// DIRECT handoff. A backwards or stale clock cannot advance a retry.
	if round.checkBypass && to == "DIRECT" && b.Pending == 1 && b.Tried == 0 && b.Due > now {
		var p proxyStats
		if ok, _ := landingSelection(idx, group, pools[0], &p, get); ok && p.online() {
			if current := retryClock(now, b.Due); current > now {
				now = current
				b.Refresh = true
			}
		}
	}
	// A previously blocked upper selector may still consider the landing
	// unavailable. Refresh once per changed path, never once per consuming exit.
	for b.Pending > 0 && !(round.checkBypass && b.Refresh && b.Due <= now) {
		pool := pools[len(pools)-b.Pending]
		// At startup Mihomo may test the landing before its fail-closed
		// dialer is ready. Repair only an explicitly failed pool. Never
		// turn a missing status or a healthy cold start into a probe.
		if b.Refresh {
			var p proxyStats
			if ok, known := landingSelection(idx, group, pool, &p, get); !ok || p.Alive == nil {
				if known && !ok {
					b.Pending, b.Refresh = 0, false
				}
				break
			}
		} else if previous.To == "" || previous.To == to {
			var p proxyStats
			if readProxy(get, pool, &p) != nil {
				break
			}
			if p.Alive == nil || *p.Alive {
				b.Pending--
				continue
			}
		}
		if !probe(pool) {
			break
		}
		b.Pending--
	}
	if b.Pending == 0 || !round.backup {
		b.Refresh = false
	}
	if n > 0 {
		if to == "REJECT" && b.Seen != 0 && !round.backup {
			// Headroom fell after a failed retry. Restore the ordinary
			// deadline, without reviving the extra checks if it returns.
			wait := int64(48)
			if b.Tried >= 7 {
				wait = 96
			}
			b.Due, b.Seen = max(b.Due, b.Seen+wait), 0
		}
		if b.ResumeDue > 0 {
			// Use the normal serial slot and recheck the live selector.
			// Do not advance the retry count or change the next deadline.
			if now >= b.Due && probe(order[0]) {
				b.Due, b.ResumeDue = b.ResumeDue, 0
				round.deferProbe = true
			}
		} else if b.Due == 0 || b.Due > now+180 {
			b.Due = now + 6
		} else if now >= b.Due {
			member := order[b.Tried%n]
			if probe(member) {
				// Let the core decide. The next sample re-reads its choice before
				// updating DNS. No user traffic is replayed and no selector is forced.
				b.Tried++
				delay := int64(6) << min(b.Tried-1, 4)
				if idx.Weak {
					delay *= 2
				} else if b.Blocked != "" {
					// Both authorized routes are down. Fill the 66s gap with
					// two pairs. In the first 96s gap, bound the interval for
					// either member to 40s. Return to the original member
					// and cadence at +186 seconds.
					switch b.Tried {
					case 3, 5, 7:
						delay = 6
					case 4, 6, 8, 11, 13:
						delay = 18
					case 9, 10, 12:
						delay = 20
					}
				} else if round.backup && to == "REJECT" && n == 1 && len(pools) == 1 && (b.Tried == 4 || b.Seen > 0 && b.Tried <= 9) {
					// No usable route. Split each of the first 48s and 96s
					// gaps in three. Never speed up a usable fallback.
					switch b.Tried {
					case 4, 7:
						b.Seen = now
					case 9:
						b.Seen = 0
					}
					delay = 16
					if b.Tried >= 7 {
						delay = 32
					}
				} else if n == 1 && len(idx.FastFronts) > 1 {
					// Staggered outages can put one front into backoff before
					// its peers switch. Move only the third retry forward;
					// keep the fourth and later deadlines unchanged.
					switch b.Tried {
					case 2:
						delay = 6
					case 3:
						delay = 30
					}
				}
				b.Due = now + min(delay, 120)
				// A multi-front outage has a 30s gap after retry three.
				// Only split it while service is actually denied.
				if delay == 30 && to == "REJECT" && round.backup && !round.parallel && len(idx.FastFronts) == 2 && len(pools) == 1 {
					b.ResumeDue, b.Due = b.Due, now+15
				}
				if b.Blocked != "" {
					// A successful primary can leave the selection unchanged.
					// Observe that case too, without scheduling another probe.
					round.deferProbe = true
				}
			}
		}
	} else if b.Pending == 0 && previous.To == to && len(order) > 0 && (idx.Nodes[order[0]] != "" || idx.Subscriptions[order[0]] != "") {
		checkStall(idx, group, key, order[0], now, &b, next, tested, get, round)
	} else {
		b.Due, b.Tried = 0, 0
	}
	if b == (MediaBudget{}) {
		delete(budgets, key)
		return exists
	}
	budgets[key] = b
	return before != b
}

// Track two downloads per opted-in path. A written request still waiting
// for its first byte has lower priority than a download. The raw
// list (including addresses and connection IDs) never enters the snapshot.
// A quiet stream can justify a check, never a policy change by itself.
type streamSamples struct {
	paths map[string]progress
	// Counter plus one. Zero means the controller did not return a complete sample.
	received uint64
}

// Mix in a short local tag so equal-length responses on different
// connections do not normally look like a stalled transfer.
func mark(id string, n uint64) uint64 {
	var tag uint16
	for i := 0; i < len(id); i++ {
		tag = tag*31 + uint16(id[i])
	}
	return n<<16 | uint64(tag)
}

func (s *streamSamples) sample(idx *compiler.ReviewIndex, pool, name string, get func(string) []byte) (progress, bool) {
	if s.paths == nil {
		s.read(idx, get("front-streams"), 256<<10)
	}
	pair, present := s.paths[pool+"\x00"+name]
	return pair, present
}

func (s *streamSamples) read(idx *compiler.ReviewIndex, raw []byte, limit int) {
	s.paths = map[string]progress{}
	var doc struct {
		DownloadTotal *uint64
		Connections   []struct {
			ID       string
			Metadata struct{ Network, Type string }
			Chains   []string
			Download *uint64
			Upload   uint64
		}
	}
	if len(raw) > limit || json.Unmarshal(raw, &doc) != nil {
		return
	}
	if doc.DownloadTotal != nil {
		if doc.Connections != nil {
			s.received = *doc.DownloadTotal + 1
		} else if len(raw) <= 1024 {
			// Mihomo uses JSON null for an empty table in some builds.
			// Distinguish that from a missing field in a partial response.
			var empty struct{ Connections json.RawMessage }
			if json.Unmarshal(raw, &empty) == nil && string(empty.Connections) == "null" {
				s.received = *doc.DownloadTotal + 1
			}
		}
	}
	for _, c := range doc.Connections {
		if c.Metadata.Network == "" || c.Metadata.Type == "" {
			s.received = 0
			continue
		}
		if !clientTCP(c.Metadata.Network, c.Metadata.Type) || len(c.Chains) < 2 {
			continue
		}
		n, p := c.Chains[0], c.Chains[1]
		if idx.Pools[p] == "" || idx.Nodes[n] == "" || len(idx.FastFronts[idx.Fronts[n]]) == 0 {
			continue
		}
		var size uint64
		if c.Download != nil {
			size = *c.Download
		} else {
			// Keep ordinary stream tracking on older controllers, but
			// never use a missing counter to corroborate a short sample.
			s.received = 0
		}
		key := p + "\x00" + n
		pair := s.paths[key]
		if size == 0 && c.Upload > 0 && c.Upload < smallTransferLimit && c.ID != "" {
			// Continuous uploads cannot inherit a first-byte deadline.
			size = c.Upload
		} else if size < smallTransferLimit {
			// This path still has a connection. Outgrowing the short
			// request limit is not the same as disappearing.
			if limit != 32<<10 {
				s.paths[key] = pair
			}
			continue
		}
		v := mark(c.ID, size)
		// An established transfer can legitimately become upload-only.
		// Track both directions in the same two bounded words. Keep the
		// download size (ranking and short-request threshold) unchanged.
		if size >= smallTransferLimit && c.Upload > 0 {
			v ^= (c.Upload * 0x9e3779b97f4a7c15) >> 48
		}
		pair.add(v)
		s.paths[key] = pair
	}
}

// FrontHint reads local health only, never connections, delays or DNS.
func FrontHint(idx compiler.ReviewIndex, events map[string]MediaEvent, get func(string) []byte) bool {
	if idx.Weak || len(idx.FastFronts) > 2 {
		return false
	}
	for group := range idx.FastFronts {
		key := idx.Paths[group][group]
		if events[key].To == "" || len(idx.FrontPools[group]) != 1 {
			continue
		}
		to := selectedFront(&idx, group, get)
		if to == "" {
			continue
		}
		if to != events[key].To {
			return true
		}
		if name, _, _, ok := stalledLanding(&idx, group, get, nil, nil, 0); ok && name != "" {
			return true
		}
	}
	return false
}

// NoteBurst remembers a pair of unanswered requests on one validated
// landing. This is not a failure or permission to change the selection.
// Read a small snapshot before the short-lived connections disappear.
func NoteBurst(idx compiler.ReviewIndex, events map[string]MediaEvent, budgets map[string]MediaBudget, now int64, get func(string) []byte) bool {
	if idx.Weak || len(idx.FastFronts) == 0 || len(idx.FastFronts) > 2 || budgets == nil {
		return false
	}
	raw := get("front-burst")
	var streams streamSamples
	streams.read(&idx, raw, 32<<10)
	if streams.received == 0 || len(streams.paths) == 0 {
		return false
	}
	type candidate struct {
		key, path, node string
		pair            progress
	}
	var candidates [2]candidate
	n := 0
	for group := range idx.FastFronts {
		key := idx.Paths[group][group]
		ev := events[key]
		if ev.To == "" || ev.Retry || ev.Recheck != "" || len(idx.FrontPools[group]) != 1 || budgets[key] != (MediaBudget{}) {
			continue
		}
		order := idx.FastFronts[group]
		if len(order) > 0 && order[0] == "REJECT" {
			order = order[1:]
		}
		if len(order) == 0 || idx.Paths[group][order[0]] != ev.To || selectedFront(&idx, group, get) != ev.To {
			continue
		}
		name, _, pair, ok := stalledLanding(&idx, group, get, &streams, nil, now)
		if !ok || name == "" || pair[1] == 0 || pair[0]>>16 >= smallTransferLimit || uint16(pair[0]) == uint16(pair[1]) {
			continue
		}
		candidates[n] = candidate{key, idx.FrontPools[group][0] + "\x00" + name, idx.Nodes[name], pair}
		n++
	}
	// Another landing can finish while the two selections are being
	// verified. Spend only the unused half of the local read budget.
	// If the global count moved, require exactly one still-open, identical
	// pair and start its entire observation period again. Never subtract
	// guessed traffic or carry a deadline across a successful download.
	if n == 2 && len(raw) <= 16<<10 {
		var last streamSamples
		last.read(&idx, get("front-burst-end"), 16<<10)
		if last.received < streams.received {
			return false
		}
		moved := last.received != streams.received
		n = 0
		for _, c := range candidates {
			p, open := last.paths[c.path]
			if open && p != c.pair || moved && !open {
				continue
			}
			candidates[n] = c
			n++
		}
		if moved {
			if n != 1 {
				return false
			}
			now, streams.received = time.Now().Unix(), last.received
		}
	}
	for _, c := range candidates[:n] {
		budgets[c.key] = MediaBudget{Suspect: c.node, Seen: now, Quiet: streams.received,
			Water: c.pair[0], Other: c.pair[1], Due: now + 3}
	}
	return n > 0
}

// Use elapsed time only inside this worker's five-second window.
// The initial sample remains the cutoff for DNS and stale state.
func retryClock(start, due int64) int64 {
	if at := time.Now().Unix(); due > start && at >= due && at <= start+5 {
		return at
	}
	return start
}

// Only two independent single-landings with opposite outage policies.
func recoveryPair(idx *compiler.ReviewIndex, a, b string) bool {
	order := idx.FastFronts[a]
	return len(order) == 2 && order[0] == "REJECT" && declaredGuard(idx, a, "REJECT") &&
		len(idx.FrontPools[a]) == 1 && directTail(idx, b) &&
		idx.FrontPools[a][0] != idx.FrontPools[b][0] && order[1] != idx.FastFronts[b][0]
}

// Called only after recoveryPair. A stale or pinned selection, an older
// due retry or ongoing failure confirmation keeps its original priority.
func bypassTransition(idx *compiler.ReviewIndex, group, to string, events map[string]MediaEvent, budgets map[string]MediaBudget, now int64) bool {
	refs := idx.Paths[group]
	key := refs[group]
	old, b := events[key].To, budgets[key]
	if to == "" || b.Due <= now || b.Due > now+12 || b.Pending != 0 || b.Suspect != "" || b.Blocked != "" {
		return false
	}
	primary := refs[idx.FastFronts[group][0]]
	return old == "DIRECT" && to == primary && b.Switch == "" ||
		old == primary && to == "DIRECT" && b.Switch == "DIRECT"
}

func serialRecoveryPair(idx *compiler.ReviewIndex, a, b, x, y string, events map[string]MediaEvent, budgets map[string]MediaBudget, now int64) bool {
	if !recoveryPair(idx, a, b) {
		return false
	}
	key := idx.Paths[a][a]
	due := budgets[key].Due
	return x == "REJECT" && events[key].To == x && due > 0 && due >= now-12 &&
		(due <= now || due <= now+5 && events[idx.Paths[b][b]].To == "DIRECT") &&
		bypassTransition(idx, b, y, events, budgets, now)
}

// A DIRECT tail means skipping this front only. Never change a selector
// or issue this check for a reject or standard-front policy.
func directTail(idx *compiler.ReviewIndex, group string) bool {
	order := idx.FastFronts[group]
	return len(order) == 2 && order[1] == "DIRECT" && declaredGuard(idx, group, "DIRECT") &&
		(idx.Nodes[order[0]] != "" || idx.Subscriptions[order[0]] != "") && len(idx.FrontPools[group]) == 1
}

// An all-down fallback can still report its first member as selected.
// Require explicit failures for both that member and the authorized tail.
// Missing or stale selection data must never authorize a direct check.
func blockedTail(idx *compiler.ReviewIndex, group, node string, get func(string) []byte) (blocked, restored bool) {
	var p proxyStats
	ok, _ := landingSelection(idx, group, idx.FrontPools[group][0], &p, get)
	if !ok || p.Alive == nil || idx.Nodes[p.Now] != node {
		return false, false
	}
	for _, target := range idx.FastFronts[group] {
		var m struct {
			Type, Fixed string
			Alive       *bool
			History     []struct{ Delay *int }
		}
		if readProxy(get, target, &m) != nil ||
			m.Fixed != "" || m.Alive == nil || len(m.History) == 0 ||
			target == "DIRECT" && !strings.EqualFold(m.Type, "Direct") {
			return false, false
		}
		delay := m.History[len(m.History)-1].Delay
		if *m.Alive || delay == nil || *delay != 0 {
			return false, target != "DIRECT" && *m.Alive && delay != nil && *delay > 0
		}
	}
	return true, false
}

func landingSelection(idx *compiler.ReviewIndex, group, pool string, p *proxyStats, get func(string) []byte) (matched, known bool) {
	id := idx.Pools[pool]
	if id == "" {
		return false, true
	}
	if readProxy(get, pool, p) != nil {
		return false, false
	}
	if p.Fixed != "" || len(p.All) != len(idx.Members[id]) {
		return false, true
	}
	// A single verified member is unambiguous even when Smart reports
	// a virtual choice. Never guess which path a multi-member group took.
	if strings.EqualFold(p.Type, "smart") {
		if len(p.All) != 1 || p.Alive == nil || p.Now != p.All[0] && !smartMarker(p) {
			return false, true
		}
		p.Now = p.All[0]
	} else if !strings.EqualFold(p.Type, "fallback") && !strings.EqualFold(p.Type, "URLTest") {
		return false, true
	}
	if !slices.Contains(p.All, p.Now) || idx.Fronts[p.Now] != group {
		return false, true
	}
	if !poolMatches(idx, pool, p) {
		return false, false
	}
	return true, true
}

// The dial can succeed while an inner TCP exchange stalls. Only trust a
// failed path belonging to the currently selected, unpinned landing.
// An empty answer is not evidence of failure.
func stalledLanding(idx *compiler.ReviewIndex, group string, get func(string) []byte, streams *streamSamples, watch *MediaBudget, now int64) (string, string, progress, bool) {
	var candidate string
	var water progress
	for _, pool := range idx.FrontPools[group] {
		var p proxyStats
		if ok, known := landingSelection(idx, group, pool, &p, get); !known {
			return "", "", progress{}, false
		} else if !ok {
			continue
		}
		if p.Alive != nil && !*p.Alive {
			return p.Now, pool, progress{}, true
		}
		var l proxyStats
		if readProxy(get, p.Now, &l) != nil {
			return "", "", progress{}, false
		}
		// A Smart group can stay healthy while our independent check
		// has just marked its only member down. Only carry that verified
		// failure through to front confirmation. A stale member history
		// alone must not start an outage or choose a different member.
		confirm := watch != nil && watch.Tried == 1 && watch.Suspect == idx.Nodes[p.Now]
		if (confirm || !strings.EqualFold(p.Type, "smart")) && l.Alive != nil && !*l.Alive && len(l.History) > 0 && l.History[len(l.History)-1].Delay != nil && *l.History[len(l.History)-1].Delay == 0 {
			return p.Now, "", progress{}, true
		}
		if streams != nil && p.online() && l.online() {
			v, stillOpen := streams.sample(idx, pool, p.Now, get)
			// A client may time out and close its stalled stream while the
			// independent landing probe fails. Finish only that pending front
			// check on a fresh, complete table for the same unpinned path.
			// Never arm a probe from TCP disappearance alone.
			if confirm && !idx.Weak && watch.Water>>16 >= smallTransferLimit && watch.Quiet == 0 &&
				watch.Due > 0 && now >= watch.Due && now-watch.Due <= 6 &&
				len(idx.FrontPools[group]) == 1 && streams.received > 0 && !stillOpen {
				return p.Now, "", progress{}, true
			}
			// No reply reached any client between two valid samples.
			// The original ordered group must still select the same node.
			if watch != nil && watch.Quiet != 0 && watch.Quiet == streams.received &&
				watch.Suspect == idx.Nodes[p.Now] && len(idx.FrontPools[group]) == 1 &&
				(!stillOpen || v == (progress{watch.Water, watch.Other})) {
				return p.Now, "", progress{}, true
			}
			if v[0] > water[0] {
				water, candidate = v, p.Now
			}
		}
	}
	return candidate, "", water, true
}

func (b *MediaBudget) waitForStall(id string, now int64, next *MediaEvent) {
	*b = MediaBudget{Suspect: id, Due: now + 3}
	next.Recheck = "pending"
}

func (b *MediaBudget) resetStall(next *MediaEvent) {
	*b = MediaBudget{}
	next.Recheck = ""
}

// Both checks are already due. Keep the older one first, breaking a tie
// in favor of the path that has no bypass. Never rank a shared first hop.
func firstStallBefore(idx *compiler.ReviewIndex, a, b stallQuery) bool {
	if a.firstDue <= 0 || b.firstDue <= 0 {
		return false
	}
	reject, bypass := a.group, b.group
	if directTail(idx, a.group) {
		reject, bypass = bypass, reject
	}
	order := idx.FastFronts[reject]
	if len(order) != 2 || order[0] != "REJECT" || !declaredGuard(idx, reject, "REJECT") ||
		!directTail(idx, bypass) || order[1] == idx.FastFronts[bypass][0] {
		return false
	}
	return a.firstDue < b.firstDue || a.firstDue == b.firstDue && a.group == reject
}

// Two observations before any extra traffic. First try an independent
// 204 via the same landing. If that works, do not penalize the front.
// Use a new worker for the front so neither check borrows its deadline.
func checkStall(idx *compiler.ReviewIndex, group, key, member string, now int64, b *MediaBudget, next *MediaEvent, tested map[string]bool, get func(string) []byte, round *frontRound) {
	if b.Quiet != 0 && (b.Water == 0 || b.Other == 0 || now < b.Seen || now-b.Seen > 30 || idx.Weak) {
		b.resetStall(next)
	}
	name, blocked, pair, known := stalledLanding(idx, group, get, &round.streams, b, now)
	if !known && b.Quiet == 0 {
		return
	}
	if !known || name == "" {
		b.resetStall(next)
		return
	}
	id := idx.Nodes[name]
	water, other := pair[0], pair[1]
	if water > 0 {
		// New requests or changed byte counts cannot inherit the short
		// sample's deadline. Start normal progress tracking from here.
		if b.Quiet != 0 {
			b.resetStall(next)
		}
		if other != 0 && (other == b.Water || other == b.Other && water != b.Water) {
			water, other = other, water
		}
		if b.Other != 0 && water == b.Other {
			b.Water = water
		}

		if b.Suspect != id || b.Water != water || now < b.Seen || b.Tried < 2 && now-b.Seen > 45 {
			*b = MediaBudget{Suspect: id, Water: water, Other: other, Seen: now}
			next.Recheck = ""
			return
		}
		if b.Tried >= 2 {
			b.Due = 0
			return
		}
		if now-b.Seen < 8 {
			return
		}
	} else if b.Quiet != 0 && b.Suspect == id && next.Recheck == "" && b.Tried == 0 {
		// Require a fresh second observation, with the same eight-second
		// minimum as a stalled transfer, before a bounded cross-check.
		next.Recheck = "pending"
		// Both samples are valid. If the worker was late, avoid an
		// extra full tick, but still require a fresh third sample.
		b.Due = max(now+1, b.Seen+8)
		return
	} else if b.Suspect != id || b.Due > now+180 || b.Quiet == 0 && b.Water != 0 && b.Tried != 1 {
		b.waitForStall(id, now, next)
		return
	}
	if now < b.Due || len(tested) >= 2 {
		return
	}
	// Recheck eligibility after the wait. If headroom fell, keep only
	// the original pool refresh. A real failure already awaiting front
	// confirmation still follows the ordinary two-step check.
	afterPause := b.Tried == 0 && b.Seen > 0 && b.Water == 0 && next.Recheck == "pending"
	if afterPause && (!round.backup || blocked == "") {
		b.Tried, next.Recheck = 2, "target"
	}
	// Mihomo keys the guard's health by the original URL. A successful
	// alternate check alone cannot clear that mark. Retry only the still
	// failed pool once, never a healthy pool or the whole front.
	if b.Tried == 2 && next.Recheck == "target" {
		// A pause can outlive the alternate success. Reconfirm a failed
		// pool before spending the original-URL retry and its 90s cooldown.
		// With no stream in this budget, Seen marks this one revalidation.
		if round.backup && blocked != "" && len(idx.FrontPools[group]) == 1 &&
			b.Seen == 0 && b.Due > 0 && b.Due < now-12 {
			b.waitForStall(id, now, next)
			b.Seen = now
			return
		}
		if blocked != "" && !tested[blocked] && selectedFront(idx, group, get) == next.To {
			tested[blocked] = true
			get(compiler.RecoveryDelayPath(blocked))
		}
		b.Tried++
		b.Due = now + 90
		return
	}
	if b.Tried >= 2 {
		b.waitForStall(id, now, next)
		return
	}
	target := name
	if b.Tried > 0 {
		target = member
	}
	if tested[target] {
		return
	}
	tested[target] = true
	path := compiler.RecoveryDelayPath(member)
	if b.Tried == 0 {
		path = "/proxies/" + policy.URLQuote(name) + "/delay?timeout=2000&expected=204&url=https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204"
	}
	// Revalidating a stale result for an already rejected pool must
	// not delay a newly failed peer with an authorized bypass.
	order := idx.FastFronts[group]
	yield := afterPause && len(idx.FastFronts) == 2 && len(order) == 2 && order[0] == "REJECT"
	job := stallQuery{group: group, key: key, path: path, deferToBypass: yield}
	if round.backup && !round.parallel && len(idx.FastFronts) == 2 && len(idx.FrontPools[group]) == 1 &&
		b.Tried == 0 && !afterPause {
		job.firstDue = b.Due
		// Established transfers use a progress window instead of a timer.
		if water > 0 {
			job.firstDue = max(job.firstDue, b.Seen+8)
		}
	}
	round.jobs = append(round.jobs, job)
	// Completing an independent failure check still takes precedence.
	if !round.parallel && len(round.jobs) == 2 &&
		(b.Tried == 1 || round.jobs[0].deferToBypass && directTail(idx, group) ||
			firstStallBefore(idx, job, round.jobs[0])) {
		round.jobs[0], round.jobs[1] = round.jobs[1], round.jobs[0]
	}
}

func finishStall(b *MediaBudget, next *MediaEvent, now int64, raw []byte) bool {
	ok := positiveDelay(raw) > 0
	if b.Tried == 0 && !ok {
		b.Tried = 1
		b.Due = now
		next.Recheck = "confirm"
		return true
	}
	switch {
	case b.Tried == 0 && (b.Water > 0 || b.Quiet != 0):
		next.Recheck = ""
	case b.Tried == 0:
		next.Recheck = "target"
	case ok:
		next.Recheck = "landing"
	default:
		next.Recheck = "unconfirmed"
	}
	b.Tried = 2
	b.Due = now + 90
	if next.Recheck == "target" {
		b.Due = now + 6
	}
	if b.Quiet != 0 {
		// Keep the normal cooldown if the landing remains unavailable.
		b.Quiet, b.Water, b.Other = 0, 0, 0
		if next.Recheck == "" {
			*b = MediaBudget{}
		}
	} else if b.Water > 0 {
		b.Due = 0
	}
	return false
}
