// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// FlowWatch is optional RAM-only state belonging to one applied generation.
// No connection ID, destination or controller name is retained. The worker
// never uses these counters as a reason to force a selection or close a flow.
type FlowWatch struct {
	Ready      func() bool           `json:"-"`
	Paths      map[string]FlowSample `json:"p,omitempty"`
	IncidentAt int64                 `json:"a,omitempty"`
	Incident   string                `json:"s,omitempty"`
	Cooldown   int64                 `json:"c,omitempty"`
}

type FlowSample struct {
	Tag      uint64 `json:"i"`
	Upload   uint64 `json:"u,omitempty"`
	Download uint64 `json:"d,omitempty"`
	Route    uint64 `json:"r,omitempty"`
	Peer     uint64 `json:"p,omitempty"`
	At       int64  `json:"t"`
	Waiting  bool   `json:"w,omitempty"`
	Signal   string `json:"s,omitempty"`
}

const smallTransferLimit = 16 << 10

func clientTCP(network, kind string) bool {
	return network == "tcp" && kind != "" && !strings.EqualFold(kind, "Inner")
}

// Keep the two greatest distinct observations without retaining the list.
// Fronts rank by transfer size and a tag, service flows by tag alone.
type progress [2]uint64

func (p *progress) add(v uint64) {
	if v > p[0] {
		p[0], v = v, p[0]
	}
	if v != p[0] && v > p[1] {
		p[1] = v
	}
}

// Service evidence requires both counters and a start time. Keep this
// narrow decoder separate from the legacy front and DNS snapshots.
type flowTable struct {
	Connections []struct {
		ID, Start        string
		Metadata         struct{ Network, Type string }
		Chains           []string
		Upload, Download *uint64
	}
}

type flowPath struct{ node, parent string }

// Follow the actual primary landing. A direct pool rule has two hops.
// For a shared fallback require the compiler's first usable member, with
// its original guard; do not borrow evidence from a backup or selector.
func flowParent(idx *compiler.ReviewIndex, pool string, chain []string) (string, bool) {
	if len(chain) != 3 {
		return "", len(chain) == 2
	}
	parent := chain[2]
	if slices.Contains(idx.FastExits, idx.Targets[parent]) {
		// This exit already owns its samples. Do not count them a second
		// time via a shared pool or bypass its own handoff and pin checks.
		return "", false
	}
	order := idx.FlowParents[parent]
	if len(order) > 0 && order[0] == "REJECT" {
		order = order[1:]
	}
	return parent, len(order) > 0 && order[0] == pool
}

func flowTag(tag uint64, parts ...string) uint64 {
	for _, part := range parts {
		for i := 0; i < len(part); i++ {
			tag = (tag ^ uint64(part[i])) * 1099511628211
		}
		tag *= 1099511628211
	}
	return tag
}

// Prefer two outstanding first replies over an idle long-lived socket.
// A replacement pair must be entirely new, on precisely the same path.
// A route tag only correlates observations. It never authorizes a probe.
func (t *flowTable) sample(idx *compiler.ReviewIndex, c mediaCandidate, shared bool, old FlowSample, after, now int64) (FlowSample, flowPath) {
	var established FlowSample
	var short progress
	fresh := true
	var route uint64
	var establishedPath, shortPath flowPath
	for _, v := range t.Connections {
		if len(v.Chains) < 2 || len(v.Chains) > 3 || v.Chains[1] != c.member ||
			!clientTCP(v.Metadata.Network, v.Metadata.Type) ||
			v.ID == "" || v.Upload == nil || v.Download == nil || *v.Upload == 0 {
			continue
		}
		node := v.Chains[0]
		path := flowPath{node, c.group}
		if shared {
			parent, ok := flowParent(idx, c.member, v.Chains)
			if !ok {
				continue
			}
			path.parent = parent
		} else if len(v.Chains) != 3 || v.Chains[2] != c.group {
			continue
		}
		id, pool := idx.Nodes[node], idx.Pools[c.member]
		if id == "" || pool == "" || !slices.Contains(idx.Members[pool], id) || len(idx.FastFronts[idx.Fronts[node]]) > 0 ||
			!poolVariant(idx, pool, id, node) {
			continue
		}
		start, err := time.Parse(time.RFC3339Nano, v.Start)
		if err != nil || start.Unix() <= after || start.Unix() > now {
			continue
		}
		// Match consecutive samples without retaining the connection ID.
		// The tag is never used to authorize a path or identify a user.
		hop := flowTag(14695981039346656037, node, c.member, path.parent)
		tag := flowTag(hop, v.ID, v.Start)
		if tag == 0 {
			continue
		}
		if *v.Download == 0 {
			if *v.Upload >= smallTransferLimit || shortPath.node != "" && shortPath != path {
				continue
			}
			fresh = fresh && start.Unix() > old.At && tag != old.Tag && tag != old.Peer
			route = hop
			shortPath = path
			short.add(tag)
		} else if established.Tag == 0 || tag == old.Tag || established.Tag != old.Tag && tag > established.Tag {
			establishedPath = path
			established = FlowSample{Tag: tag, Upload: *v.Upload, Download: *v.Download, At: now}
		}
	}
	if short[1] != 0 {
		s := FlowSample{Tag: short[0], Peer: short[1], At: now, Route: route}
		if fresh && old.Peer != 0 && route != 0 && old.Route == route && now-old.At >= 8 && now-old.At <= 45 {
			// Short TLS attempts may have closed before the next local read.
			// This still needs an independent, newer same-URL node failure.
			s.Signal = "stalled"
		}
		return s, shortPath
	}
	return established, establishedPath
}

// For an established connection require two consecutive small writes
// without download progress. No traffic, bulk uploads, counter resets
// or a replacement connection do not confirm a stalled transfer.
func (s FlowSample) observe(old FlowSample) FlowSample {
	if s.Tag == 0 || old.Tag != s.Tag || old.Peer != s.Peer || s.At < old.At || s.At-old.At > 45 ||
		s.Download != old.Download || s.Upload < old.Upload || s.Upload-old.Upload >= smallTransferLimit {
		return s
	}
	if s.At-old.At < 8 {
		return old
	}
	if s.Peer == 0 && s.Upload == old.Upload {
		if old.Signal == "" && !old.Waiting {
			return old
		}
		return s
	}
	s.Waiting = true
	if s.Peer != 0 || old.Waiting {
		s.Signal = "stalled"
		if old.Signal != "" {
			s.Signal = old.Signal
		}
	}
	return s
}

// The selected child must have independently failed the original test URL.
// A newer successful pool sample supersedes that evidence.
func flowFailure(idx *compiler.ReviewIndex, c mediaCandidate, path flowPath, since, now int64, get func(string) []byte) (verified, failed bool) {
	node := path.node
	// Re-read a shared parent only after the passive evidence threshold.
	if path.parent != "" && path.parent != c.group {
		var parent recoveryGroup
		if readProxy(get, path.parent, &parent) != nil || !parent.online() ||
			!parent.ordinary() || !parent.unchangedFallback(c.member, idx.FlowParents[path.parent]) {
			return false, false
		}
	}
	var p, n recoverySample
	if !p.landing(idx, c.member, node, get) || !p.online() || !availableFront(idx, node, get) {
		return false, false
	}
	if readProxy(get, node, &n) != nil || n.Fixed != "" || !currentCandidate(c, get) {
		return false, false
	}
	at, d := n.result(compiler.RecoveryProbeURL, false)
	passed, ms := p.result(compiler.RecoveryProbeURL, false)
	return true, d == 0 && ms > 0 && at.After(passed) && at.Unix() >= since && at.Unix() <= now && now-at.Unix() <= 30
}

// Share one bounded local read across all opt-in groups. Active
// monitoring never changes the timer, front queue or ordinary retry budget.
func (w *FlowWatch) observe(idx *compiler.ReviewIndex, active []mediaCandidate, events map[string]MediaEvent, now int64, get func(string) []byte, dns *dnsSnapshot) bool {
	if w == nil {
		return false
	}
	// Single anonymous observation, retained only in this generation's
	// RAM snapshot. It is display-only and cannot schedule a probe.
	expired := w.IncidentAt != 0 && (now < w.IncidentAt || now-w.IncidentAt > 300)
	if expired {
		w.Incident, w.IncidentAt = "", 0
	}
	old := w.Paths
	w.Paths = nil
	var table flowTable
	if len(active) == 0 || w.Ready == nil || !w.Ready() {
		return expired || len(old) != 0
	}
	read := func(path string) []byte {
		if !w.Ready() {
			return nil
		}
		return get(path)
	}
	// No second read on a handoff, even when the first response was
	// oversized or unavailable. Missing samples break the evidence chain.
	raw := dns.burst
	if !dns.loaded {
		raw = get("front-burst")
	}
	if len(raw) > 32<<10 || json.Unmarshal(raw, &table) != nil || len(table.Connections) == 0 {
		return expired || len(old) != 0
	}
	changed := expired
	// One extra slot per distinct opted-in pool, independent of rule count.
	// Use a pool label for shared evidence, never attribute it to the owner.
	for i := 0; i < 2*len(active); i++ {
		c := active[i%len(active)]
		shared := i >= len(active)
		key := c.key
		if shared {
			if idx.FlowParents == nil {
				break
			}
			key = "pool:" + idx.Pools[c.member]
			if w.Paths[key].Tag != 0 {
				continue
			}
		}
		prev := old[key]
		s, path := table.sample(idx, c, shared, prev, events[c.key].At, now)
		if s.Tag == 0 {
			continue
		}
		s = s.observe(prev)
		// A second wakeup in the same second reuses the first sample.
		// Do not turn a replay into another independent verification.
		if s.Signal == "stalled" && s.At == now && prev.At != now {
			verified, failed := flowFailure(idx, c, path, prev.At, now, read)
			if !verified || !w.Ready() {
				continue
			}
			if failed && now >= w.Cooldown {
				w.Cooldown = now + 90
				s.Signal = recoveryCheck(c.member, read)
				if s.Signal == "landing" {
					s.Signal = "failed"
				}
				changed = true
			}
			if s.Signal != "stalled" || w.IncidentAt == 0 || now-w.IncidentAt > 90 {
				w.IncidentAt, w.Incident = now, s.Signal
				changed = true
			}
		}
		if w.Paths == nil {
			w.Paths = map[string]FlowSample{}
		}
		w.Paths[key] = s
		changed = changed || s != prev
	}
	return changed || len(w.Paths) != len(old)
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
	s.received = 0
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
