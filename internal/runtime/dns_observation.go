// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// The controller exposes connection counters, not per-DNS-request trace IDs.
// Retain only local counter IDs and redacted paths for the duration of a probe.
type dnsCounter struct {
	up, down     uint64
	path         dnsPath
	via          string
	front, start string
}
type dnsPath struct {
	Exit     string `json:"exit"`
	Fallback bool   `json:"fallback,omitempty"`
	Group    string `json:"group,omitempty"`
	Pool     string `json:"pool,omitempty"`
	Node     string `json:"node,omitempty"`
}

// Both diagnostics and DNS observations translate a nonempty inner-to-outer
// chain the same way. Only identifiers in the compiled index may leave it.
func redactedPath(idx *compiler.ReviewIndex, chain []string) dnsPath {
	p := dnsPath{Exit: "policy"}
	if chain[0] == "DIRECT" {
		p.Exit = "direct"
	}
	for _, name := range chain {
		if id := idx.Targets[name]; id != "" {
			p.Group = id
		}
		if id := idx.Pools[name]; id != "" {
			p.Pool = id
		}
		if id := idx.Nodes[name]; id != "" {
			p.Node = id
		}
	}
	return p
}

type connectionTable struct {
	DownloadTotal *uint64
	Connections   []struct {
		ID, Start        string
		Metadata         struct{ Type, Network, DestinationIP, DestinationPort string }
		Chains           []string
		Upload, Download uint64
	}
}

func encryptedDNS(kind, network, address, port string) bool {
	if network != "tcp" || !strings.EqualFold(kind, "Inner") || port != "443" {
		return false
	}
	switch address {
	case "1.1.1.1", "8.8.8.8", "223.5.5.5", "1.12.12.12":
		return true
	}
	return false
}

func dnsCounters(idx *compiler.ReviewIndex, raw []byte) map[string]dnsCounter {
	var b connectionTable
	if len(raw) > 2<<20 || json.Unmarshal(raw, &b) != nil || b.Connections == nil && b.DownloadTotal == nil {
		return nil
	}
	rows := map[string]dnsCounter{}
	for _, x := range b.Connections {
		m := x.Metadata
		if x.ID == "" || len(x.Chains) == 0 || !encryptedDNS(m.Type, m.Network, m.DestinationIP, m.DestinationPort) {
			continue
		}
		p := redactedPath(idx, x.Chains)
		c := dnsCounter{up: x.Upload, down: x.Download, path: p}
		if len(x.Chains) >= 2 && p.Node != "" {
			c.front, c.start = idx.Fronts[x.Chains[0]], x.Start
		}
		c.via = dnsMember(idx, x.Chains)
		c.path.Fallback = sensitiveTarget(p.Group) && dailyTarget(idx, c.via)
		rows[x.ID] = c
	}
	return rows
}

// Use the immediate child of the outer owner. A daily fallback may use the
// same pool as the primary. A standalone DNS rule has no parent to invalidate.
func dnsMember(idx *compiler.ReviewIndex, chain []string) string {
	if len(chain) < 3 || chain[0] == "DIRECT" || chain[0] == "REJECT" {
		return ""
	}
	group, via := idx.Targets[chain[len(chain)-1]], chain[len(chain)-2]
	if !RecoveryTarget(group) || !knownDNSExit(idx, group, via) {
		return ""
	}
	if pool := idx.Pools[via]; pool != "" {
		id := idx.Nodes[chain[0]]
		if len(chain) != 3 || id == "" || !slices.Contains(idx.Members[pool], id) ||
			!poolVariant(idx, pool, id, chain[0]) {
			return ""
		}
	}
	return via
}

// ProbeDNS is explicitly requested. Ignore stale connections, idle pools,
// one-way handshakes, failed answers and ambiguous simultaneous paths.
func ProbeDNS(idx compiler.ReviewIndex, q string, get func(string) []byte) map[string]any {
	return ProbeDNSFamily(idx, q, false, get)
}

// Only the address family is selectable. Never interpolate a DNS type or
// arbitrary resolver supplied by a client into the controller URL.
func DNSAnswer(q string, v6 bool, get func(string) []byte) string {
	rr, code := "A", 1
	if v6 {
		rr, code = "AAAA", 28
	}
	var answer struct {
		Status *int
		Answer []struct {
			Type int
			Data string
		}
	}
	raw := get("/dns/query?name=" + q + "&type=" + rr)
	if len(raw) > 65536 || json.Unmarshal(raw, &answer) != nil || answer.Status == nil {
		return "unknown"
	}
	if *answer.Status == 0 {
		for _, a := range answer.Answer {
			if ip, e := netip.ParseAddr(a.Data); e == nil && a.Type == code && ip.Is6() == v6 && !ip.Is4In6() && ip.Zone() == "" {
				return "resolved"
			}
		}
	}
	return "no_answer"
}

// Snapshot the same counters on both sides of a single, opt-in query.
func ProbeDNSFamily(idx compiler.ReviewIndex, q string, v6 bool, get func(string) []byte) map[string]any {
	before := dnsCounters(&idx, get("/connections"))
	res := map[string]any{"result": DNSAnswer(q, v6, get)}
	if res["result"] == "unknown" {
		return res
	}
	if before == nil {
		res["incomplete"] = true
	}
	if res["result"] != "resolved" || before == nil {
		return res
	}
	after := dnsCounters(&idx, get("/connections"))
	if after == nil {
		res["incomplete"] = true
		return res
	}
	var chosen dnsCounter
	reused := false
	for id, n := range after {
		old := before[id]
		if n.up <= old.up || n.down <= old.down {
			continue
		}
		if chosen.path.Exit != "" && (chosen.path != n.path || chosen.via != n.via) {
			res["mixed"] = true
			return res
		}
		if _, ok := before[id]; ok {
			if old.path != n.path || old.via != n.via {
				res["mixed"] = true
				return res
			}
			reused = true
		}
		chosen = n
	}
	if chosen.path.Exit != "" {
		res["reused"] = reused
		res["path"] = chosen.path
	}
	key := chosen.path.Group
	if chosen.via == "" {
		return res
	}
	if strings.HasPrefix(key, "exit:") {
		// Read only. A positive observation must be from a declared
		// member of the very same ordered fallback, including its guard.
		for name, group := range idx.Targets {
			order := idx.FlowParents[name]
			if group == key && slices.Contains(order, chosen.via) {
				now := readSelection(&idx, key, order, nil, get)
				if chosen.stale(now) {
					res["stale_group"] = key
					res["observed_member"] = mediaRef(&idx, chosen.via)
					res["current_member"] = mediaRef(&idx, now.member)
				}
				break
			}
		}
	} else if (MediaTarget(key) || sensitiveTarget(key)) && chosen.stale(currentExit(&idx, key, nil, nil, get)) {
		res["stale_group"] = key
	}
	return res
}

func knownDNSExit(idx *compiler.ReviewIndex, key, name string) bool {
	return idx.Pools[name] != "" || dailyTarget(idx, name) || !sensitiveTarget(key) && idx.Subscriptions[name] != ""
}

type dnsSelection struct {
	member string
	legacy bool
	order  []string
}

func (c *dnsCounter) stale(now dnsSelection) bool {
	return now.member != "" && c.via != "" && c.via != now.member && (!now.legacy || c.path.Fallback)
}

func currentExit(idx *compiler.ReviewIndex, group string, order []string, cfg map[string]any, get func(string) []byte) dnsSelection {
	if !sensitiveTarget(group) && !MediaTarget(group) && !slices.Contains(idx.FastExits, group) {
		return dnsSelection{}
	}
	return readSelection(idx, group, order, cfg, get)
}

func readSelection(idx *compiler.ReviewIndex, group string, order []string, cfg map[string]any, get func(string) []byte) dnsSelection {
	for name, key := range idx.Targets {
		if key != group {
			continue
		}
		// Keep the potentially large probe history out of this narrow read.
		var x struct {
			Now, Type, Fixed string
			Alive            bool
			All              []string
		}
		if readProxy(get, name, &x) != nil || x.Fixed != "" || len(order) > 0 && !slices.Equal(x.All, order) ||
			x.All != nil && !slices.Contains(x.All, x.Now) {
			break
		}
		if strings.HasPrefix(group, "exit:") && (len(order) == 0 || !slices.Equal(order, idx.FlowParents[name])) {
			break
		}
		// Manual requests must match the applied policy before reading any
		// connections. The worker already validated this exact order.
		if cfg != nil {
			sensitive := sensitiveTarget(group)
			if len(x.All) > 0 {
				p := proxyStats{Type: x.Type, Now: x.Now, All: x.All}
				if mediaOrder(idx, &p, cfg, sensitive) == nil {
					break
				}
			} else {
				// Legacy controllers lack an order. Still require membership
				// in this exact policy or its configured terminal action.
				ref := mediaRef(idx, x.Now)
				if sensitive {
					ref = idx.Pools[x.Now]
				}
				if !slices.Contains(mediaMembers(cfg, sensitive), any(ref)) &&
					!(x.Now == "REJECT" && cfg["fail_closed"] == true || dailyTarget(idx, x.Now) && cfg["fail_closed"] == false) {
					break
				}
			}
		}
		// A legacy status without the selector order can only confirm the original
		// daily-to-pool handoff. Never extend that exception to new paths.
		fallback := strings.EqualFold(x.Type, "Fallback")
		if sensitiveTarget(group) && len(x.All) == 0 {
			if (fallback || x.Type == "") && x.Alive && idx.Pools[x.Now] != "" {
				return dnsSelection{member: x.Now, legacy: true}
			}
			break
		}
		if fallback && (x.Now == "REJECT" || x.Alive && knownDNSExit(idx, group, x.Now)) {
			return dnsSelection{member: x.Now, order: x.All}
		}
		break
	}
	return dnsSelection{}
}

var dnsID = regexp.MustCompile("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")

// Recheck the group's choice before closing stale internal DoH transports.
// Never accept connection IDs over RPC.
func ReconnectDNS(idx compiler.ReviewIndex, group string, cfg map[string]any, get func(string) []byte, closeOne func(string) bool) (int, bool) {
	if len(mediaMembers(cfg, sensitiveTarget(group))) == 0 {
		return 0, false
	}
	n, ok := reconnect(idx, group, "", get, closeOne, nil, cfg)
	return n, ok && n > 0
}

// One bounded snapshot per observation pass. Revalidate each group's live
// choice on both sides of the read; never cache controller authorization.
type dnsSnapshot struct {
	loaded bool
	rows   map[string]dnsCounter
	// Only the media worker can reuse a bounded response for passive
	// observation. Neither the raw table nor its connection IDs survive it.
	ready func() bool
	burst []byte
}

// Both cleanup paths require a complete local read, a validated controller
// ID and data in both directions. Each caller must still recheck selection.
func (s *dnsSnapshot) ids(idx *compiler.ReviewIndex, get func(string) []byte, match func(dnsCounter) bool) ([]string, bool) {
	if !s.loaded {
		capture := s.ready != nil && s.ready()
		raw := get("/connections")
		s.rows = dnsCounters(idx, raw)
		if capture && s.rows != nil && len(raw) <= 32<<10 {
			s.burst = raw
		}
		s.loaded = true
	}
	var ids []string
	for id, c := range s.rows {
		if c.up > 0 && c.down > 0 && dnsID.MatchString(id) && match(c) {
			ids = append(ids, id)
		}
	}
	return ids, s.rows != nil
}

func reconnect(idx compiler.ReviewIndex, group, expected string, get func(string) []byte, closeOne func(string) bool, snapshot *dnsSnapshot, cfg map[string]any, order ...string) (int, bool) {
	now := currentExit(&idx, group, order, cfg, get)
	if now.member == "" || expected != "" && now.member != expected {
		return 0, false
	}
	if snapshot == nil {
		snapshot = &dnsSnapshot{}
	}
	ids, ok := snapshot.ids(&idx, get, func(c dnsCounter) bool {
		return c.path.Group == group && c.stale(now)
	})
	if !ok {
		return 0, false
	}
	after := currentExit(&idx, group, now.order, nil, get)
	if after.member != now.member || after.legacy != now.legacy || len(after.order) != len(now.order) {
		return 0, false
	}
	return closeDNS(ids, closeOne)
}

const maxDNSCloses = 4

func closeDNS(ids []string, closeOne func(string) bool) (int, bool) {
	// Bound work per tick. The next observation re-reads the connections
	// and revalidates the group, never carrying connection IDs across ticks.
	slices.Sort(ids)
	count := 0
	for _, id := range ids[:min(maxDNSCloses, len(ids))] {
		if !closeOne(id) {
			return count, false
		}
		count++
	}
	return count, count == len(ids)
}

// DatagramActivity is positive traffic evidence or an unanswered retry.
// Destination port 443 alone cannot identify QUIC. Never export endpoints.
type DatagramActivity struct {
	Reply bool `json:"reply"`
	V4    bool `json:"v4,omitempty"`
	V6    bool `json:"v6,omitempty"`
}

// Ages of the earliest still-visible, bidirectional connections opened
// after an observed switch. Neither value is an application success time.
type observedAfter struct {
	DNS int64 `json:"dns,omitempty"`
	TCP int64 `json:"tcp,omitempty"`
}

// RecoveryTraffic runs only on an explicit diagnosis. Connection IDs,
// endpoints, timestamps and counters never leave this call. Counters from
// before a switch cannot demonstrate that an older connection recovered.
func RecoveryTraffic(idx *compiler.ReviewIndex, events map[string]MediaEvent, health map[string]any, now int64, read func() []byte, packets map[string]DatagramActivity) map[string]string {
	checks, _ := health["front_checks"].(map[string]MediaEvent)
	paths, _ := health["paths"].(map[string]string)
	pins, _ := health["pins"].(map[string]string)
	groups, _ := health["groups"].(map[string]string)
	selected, _ := health["media"].(map[string][]string)
	fronts := map[string]MediaEvent{}
	for group, order := range idx.FastFronts {
		refs := idx.Paths[group]
		id := refs[group]
		e := checks[id]
		if e.At <= 0 || e.At > now || e.From == "" || e.From == e.To || e.To == "" || e.To == "REJECT" || paths[id] != e.To || pins[id] != "" {
			continue
		}
		for _, name := range order {
			if refs[name] == e.From {
				fronts[group] = e
				break
			}
		}
	}
	if len(fronts) == 0 && len(events) == 0 {
		return nil
	}
	type sample struct {
		group, start string
		bytes        uint64
	}
	// One connection can prove both an exit and a landing. Keep the
	// group in the sample and reuse the same ID index type for each.
	old, landed := map[string]sample{}, map[string]sample{}
	// A second, already bounded observation can confirm a retry. Neither
	// silence nor a single request is an outage or a reason to send probes.
	var sent map[string]sample
	result := map[string]string{}
	var after map[string]observedAfter
	for pass := 0; pass < 2; pass++ {
		var table connectionTable
		raw := read()
		if len(raw) > 256<<10 || json.Unmarshal(raw, &table) != nil || table.Connections == nil {
			break
		}
		for _, c := range table.Connections {
			last := len(c.Chains) - 1
			dns := health != nil && c.Download > 0 && encryptedDNS(c.Metadata.Type, c.Metadata.Network, c.Metadata.DestinationIP, c.Metadata.DestinationPort)
			udp := packets != nil && c.Metadata.Network == "udp" && c.Metadata.Type != "" && !strings.EqualFold(c.Metadata.Type, "Inner")
			if last < 1 || c.ID == "" || c.Upload == 0 || !dns && !udp && !clientTCP(c.Metadata.Network, c.Metadata.Type) {
				continue
			}
			outer := c.Chains[last]
			key := idx.Targets[outer]
			e := events[key]
			media := RecoveryTarget(key) && e.At > 0 && e.At <= now && e.To != "" && e.From != "" && e.To != "REJECT" && pins[key] == ""
			if !media && (udp || len(fronts) == 0) {
				continue
			}
			t, err := time.Parse(time.RFC3339Nano, c.Start)
			if err != nil || t.Unix() > now+1 {
				continue
			}
			if udp {
				// Rule zero rejects client UDP/443. It cannot be
				// evidence of an outage on the user's intended exit.
				port, err := strconv.ParseUint(c.Metadata.DestinationPort, 10, 16)
				if err != nil || port == 0 || port == 443 || t.Unix() <= e.At || mediaRef(idx, c.Chains[last-1]) != e.To {
					continue
				}
				h := packets[key]
				if c.Download == 0 {
					if pass == 0 {
						if sent == nil {
							sent = map[string]sample{}
						}
						sent[c.ID] = sample{key, c.Start, c.Upload}
						continue
					}
					b := sent[c.ID]
					if h.Reply || b.group != key || b.start != c.Start || c.Upload <= b.bytes {
						continue
					}
				} else if !h.Reply {
					h = DatagramActivity{Reply: true}
				}
				if ip, err := netip.ParseAddr(c.Metadata.DestinationIP); err == nil {
					ip = ip.Unmap()
					if !ip.IsUnspecified() {
						h.V4 = h.V4 || ip.Is4()
						h.V6 = h.V6 || ip.Is6()
					}
				}

				packets[key] = h
				continue
			}
			// Transitions are recorded in whole seconds. Ignore the
			// boundary second instead of assigning a connection by guess.
			record := func(key string, e MediaEvent, via string, landing bool) {
				if t.Unix() > e.At && c.Download > 0 && (landing || via == e.To) {
					if health != nil && e.From != e.To && (!RecoveryTarget(key) || len(selected[key]) > 0 && selected[key][0] == e.To) {
						if after == nil {
							after = make(map[string]observedAfter)
						}
						x, elapsed := after[key], t.Unix()-e.At
						if dns {
							if x.DNS == 0 || elapsed < x.DNS {
								x.DNS = elapsed
							}
						} else if x.TCP == 0 || elapsed < x.TCP {
							x.TCP = elapsed
						}
						after[key] = x
					}
					if dns {
						return
					}
					switch result[key] {
					case "old", "both":
						result[key] = "both"
					default:
						result[key] = "new"
					}
				} else if !dns && t.Unix() < e.At && e.From != "REJECT" && (landing || via == e.From) {
					samples := old
					if landing {
						samples = landed
					}
					if pass == 0 {
						samples[c.ID] = sample{key, c.Start, c.Download}
					} else if before := samples[c.ID]; before.group == key && before.start == c.Start && c.Download > before.bytes {
						if result[key] == "new" || result[key] == "both" {
							result[key] = "both"
						} else {
							result[key] = "old"
						}
					}
				}
			}
			if media && (!dns || dnsMember(idx, c.Chains) != "") {
				record(key, e, mediaRef(idx, c.Chains[last-1]), false)
			}
			if len(fronts) == 0 {
				continue
			}
			// The controller often reports the landing and its dialer as
			// separate connections. Never infer the dialer from a selector.
			if front, ok := fronts[outer]; ok {
				refs := idx.Paths[outer]
				record(refs[outer], front, refs[c.Chains[last-1]], false)
				continue
			}
			node, pool := c.Chains[0], c.Chains[1]
			group, id := idx.Fronts[node], idx.Pools[pool]
			if front, ok := fronts[group]; ok && id != "" && groups[id] == pool && slices.Contains(idx.FrontPools[group], pool) {
				n := idx.Nodes[node]
				if slices.Contains(idx.Members[id], n) && poolVariant(idx, id, n, node) {
					record("landing:"+idx.Paths[group][group], front, "", true)
				}
			}
		}
		if len(old) == 0 && len(landed) == 0 && len(sent) == 0 {
			break
		}
	}
	if len(after) > 0 {
		health["observed_after"] = after
	}
	return result
}
