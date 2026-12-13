// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// The controller exposes connection counters, not per-DNS-request trace IDs.
// Retain only local counter IDs and redacted paths for the duration of a probe.
type dnsCounter struct {
	up, down uint64
	path     dnsPath
	fallback bool
}
type dnsPath struct {
	Exit     string `json:"exit"`
	Fallback bool   `json:"fallback,omitempty"`
	Group    string `json:"group,omitempty"`
	Pool     string `json:"pool,omitempty"`
	Node     string `json:"node,omitempty"`
}

func dnsCounters(idx compiler.ReviewIndex, raw []byte) map[string]dnsCounter {
	var b struct {
		DownloadTotal *uint64
		Connections   []struct {
			ID               string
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
		rows[x.ID] = dnsCounter{x.Upload, x.Download, p, fallback}
	}
	return rows
}

// ProbeDNS is explicitly requested. Ignore stale connections, idle pools,
// one-way handshakes, failed answers and ambiguous simultaneous paths.
func ProbeDNS(idx compiler.ReviewIndex, q string, get func(string) []byte) map[string]any {
	before := dnsCounters(idx, get("/connections"))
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
	if res["result"] != "resolved" || before == nil {
		return res
	}
	after := dnsCounters(idx, get("/connections"))
	var chosen dnsPath
	fallback := false
	for id, n := range after {
		old := before[id]
		if n.up <= old.up || n.down <= old.down {
			continue
		}
		if chosen.Exit != "" && chosen != n.path {
			res["mixed"] = true
			return res
		}
		chosen = n.path
		fallback = fallback || n.fallback
	}
	if chosen.Exit != "" {
		res["path"] = chosen
	}
	if fallback && currentPool(idx, chosen.Group, get) != "" {
		res["stale_group"] = chosen.Group
	}
	return res
}

func currentPool(idx compiler.ReviewIndex, group string, get func(string) []byte) string {
	if group != "AI" && group != "HQ_IP" {
		return ""
	}
	for name, key := range idx.Targets {
		if key != group {
			continue
		}
		var x struct {
			Now   string
			Alive bool
		}
		if json.Unmarshal(get("/proxies/"+policy.URLQuote(name)), &x) == nil && x.Alive {
			return idx.Pools[x.Now]
		}
	}
	return ""
}

var dnsID = regexp.MustCompile("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")

// Only terminate the core's own fallback DoH transports after its group
// has actually returned to a known landing pool. Never accept IDs over RPC.
func ReconnectDNS(idx compiler.ReviewIndex, group string, get func(string) []byte, closeOne func(string) bool) (int, bool) {
	pool := currentPool(idx, group, get)
	if pool == "" {
		return 0, false
	}
	rows := dnsCounters(idx, get("/connections"))
	if rows == nil {
		return 0, false
	}
	var ids []string
	for id, c := range rows {
		if c.fallback && c.path.Group == group && c.down > 0 && c.up > 0 && dnsID.MatchString(id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 || len(ids) > 4 || currentPool(idx, group, get) != pool {
		return 0, false
	}
	count := 0
	for _, id := range ids {
		if !closeOne(id) {
			return count, false
		}
		count++
	}
	return count, true
}
