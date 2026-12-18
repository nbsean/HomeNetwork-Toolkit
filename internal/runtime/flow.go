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
			idx.Variants[pool] != nil && idx.Variants[pool][id] != node {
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
func (w *FlowWatch) observe(idx *compiler.ReviewIndex, active []mediaCandidate, events map[string]MediaEvent, now int64, get func(string) []byte) bool {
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
	raw := get("front-burst")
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
		if s.Signal == "stalled" && s.At == now {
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
