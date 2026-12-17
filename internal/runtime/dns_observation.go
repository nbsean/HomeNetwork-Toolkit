// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// The controller exposes connection counters, not per-DNS-request trace IDs.
// Retain only local counter IDs and redacted paths for the duration of a probe.
type dnsCounter struct {
	up, down     uint64
	path         dnsPath
	fallback     bool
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

func dnsCounters(idx *compiler.ReviewIndex, raw []byte) map[string]dnsCounter {
	var b struct {
		DownloadTotal *uint64
		Connections   []struct {
			ID, Start        string
			Metadata         struct{ Type, Network, DestinationIP, DestinationPort string }
			Chains           []string
			Upload, Download uint64
		}
	}
	if len(raw) > 2<<20 || json.Unmarshal(raw, &b) != nil || b.Connections == nil && b.DownloadTotal == nil {
		return nil
	}
	rows := map[string]dnsCounter{}
	for _, x := range b.Connections {
		m := x.Metadata
		if x.ID == "" || len(x.Chains) == 0 || !strings.EqualFold(m.Type, "Inner") || m.Network != "tcp" || m.DestinationPort != "443" {
			continue
		}
		switch m.DestinationIP {
		case "1.1.1.1", "8.8.8.8", "223.5.5.5", "1.12.12.12":
		default:
			continue
		}
		p := dnsPath{Exit: "policy"}
		if x.Chains[0] == "DIRECT" {
			p.Exit = "direct"
		}
		fallback := len(x.Chains) >= 3 && idx.Targets[x.Chains[len(x.Chains)-2]] == "PROXY"
		for _, s := range x.Chains {
			if id := idx.Targets[s]; id != "" {
				p.Group = id
			}
			if id := idx.Pools[s]; id != "" {
				p.Pool = id
			}
			if id := idx.Nodes[s]; id != "" {
				p.Node = id
			}
		}
		outer := idx.Targets[x.Chains[len(x.Chains)-1]]
		fallback = fallback && outer == p.Group && (outer == "AI" || outer == "HQ_IP") && x.Chains[0] != "REJECT" && x.Chains[0] != "DIRECT"
		p.Fallback = fallback
		c := dnsCounter{up: x.Upload, down: x.Download, path: p, fallback: fallback}
		if len(x.Chains) >= 2 && p.Node != "" {
			c.front, c.start = idx.Fronts[x.Chains[0]], x.Start
		}
		if MediaTarget(outer) && len(x.Chains) >= 3 {
			via := x.Chains[len(x.Chains)-2]
			if knownMediaExit(idx, via) {
				c.via = via
			}
		}
		rows[x.ID] = c
	}
	return rows
}

// ProbeDNS is explicitly requested. Ignore stale connections, idle pools,
// one-way handshakes, failed answers and ambiguous simultaneous paths.
func ProbeDNS(idx compiler.ReviewIndex, q string, get func(string) []byte) map[string]any {
	before := dnsCounters(&idx, get("/connections"))
	var answer struct {
		Status *int
		Answer []struct {
			Type int
			Data string
		}
	}
	res := map[string]any{"result": "unknown"}
	raw := get("/dns/query?name=" + q + "&type=A")
	if len(raw) > 65536 || json.Unmarshal(raw, &answer) != nil || answer.Status == nil {
		return res
	}
	res["result"] = "no_answer"
	if *answer.Status != 0 {
		return res
	}
	for _, a := range answer.Answer {
		if ip, e := netip.ParseAddr(a.Data); e == nil && ip.Is4() && a.Type == 1 {
			res["result"] = "resolved"
			break
		}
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
			reused = true
		}
		chosen = n
	}
	if chosen.path.Exit != "" {
		res["reused"] = reused
		res["path"] = chosen.path
	}
	if (chosen.fallback || chosen.via != "") && chosen.stale(currentExit(&idx, chosen.path.Group, get)) {
		res["stale_group"] = chosen.path.Group
	}
	return res
}

func knownMediaExit(idx *compiler.ReviewIndex, name string) bool {
	return idx.Pools[name] != "" || idx.Subscriptions[name] != "" || idx.Targets[name] == "PROXY"
}

func (c dnsCounter) stale(now string) bool {
	return now != "" && (c.fallback || c.via != "" && c.via != now)
}

func currentExit(idx *compiler.ReviewIndex, group string, get func(string) []byte) string {
	if group != "AI" && group != "HQ_IP" && !MediaTarget(group) {
		return ""
	}
	for name, key := range idx.Targets {
		if key != group {
			continue
		}
		var x struct {
			Now   string
			Alive bool
			Type  string
		}
		if readProxy(get, name, &x) != nil {
			return ""
		}
		if MediaTarget(group) {
			if strings.EqualFold(x.Type, "Fallback") && (x.Now == "REJECT" || x.Alive && knownMediaExit(idx, x.Now)) {
				return x.Now
			}
		} else if x.Alive {
			return idx.Pools[x.Now]
		}
	}
	return ""
}

var dnsID = regexp.MustCompile("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")

// Recheck the group's choice before closing stale internal DoH transports.
// Never accept connection IDs over RPC.
func ReconnectDNS(idx compiler.ReviewIndex, group string, get func(string) []byte, closeOne func(string) bool) (int, bool) {
	n, ok := reconnect(idx, group, "", get, closeOne, nil)
	return n, ok && n > 0
}

// One bounded snapshot per observation pass. Revalidate each group's live
// choice on both sides of the read; never cache controller authorization.
type dnsSnapshot struct {
	loaded bool
	rows   map[string]dnsCounter
}

func reconnect(idx compiler.ReviewIndex, group, expected string, get func(string) []byte, closeOne func(string) bool, snapshot *dnsSnapshot) (int, bool) {
	now := currentExit(&idx, group, get)
	if now == "" || expected != "" && now != expected {
		return 0, false
	}
	if snapshot == nil {
		snapshot = &dnsSnapshot{}
	}
	if !snapshot.loaded {
		snapshot.rows = dnsCounters(&idx, get("/connections"))
		snapshot.loaded = true
	}
	rows := snapshot.rows
	if rows == nil {
		return 0, false
	}
	var ids []string
	for id, c := range rows {
		if c.stale(now) && c.path.Group == group && c.down > 0 && c.up > 0 && dnsID.MatchString(id) {
			ids = append(ids, id)
		}
	}
	if currentExit(&idx, group, get) != now {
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
