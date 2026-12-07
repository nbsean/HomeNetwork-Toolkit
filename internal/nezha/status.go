// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"encoding/json"
	"regexp"
)

// Node status (v2.3.0): /etc/homenet-export/status.v1.json written by
// node-manager.sh, read by the same read-only pull (fs.read) after the
// export. It carries no credential: names, protocols, ports, engine image
// versions, container states, the firewall kind. Every field is checked
// against a closed alphabet; an unreadable or invalid file is simply not
// shown (the export pull is unaffected).

// NodeStatus is one managed node.
type NodeStatus struct {
	Name        string `json:"name"`
	Protocol    string `json:"protocol"`
	Port        int    `json:"port"`
	Transport   string `json:"transport"`
	SharedFront bool   `json:"shared_front"`
	Engine      string `json:"engine"`
	Version     string `json:"version"`
	State       string `json:"state"`
	Cert        string `json:"cert"`
	Origin      string `json:"origin"`
}

// LegacyNode is a one-click deployed node that can be taken over.
type LegacyNode struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

// NodesStatus is the validated status document.
type NodesStatus struct {
	GeneratedAt string       `json:"generated_at"`
	FrontPort   int          `json:"front_port"`
	Firewall    string       `json:"firewall"`
	Nodes       []NodeStatus `json:"nodes"`
	// Legacy: nodes of the old one-click deploy not taken over yet (protocol, port)
	Legacy []LegacyNode `json:"legacy"`
}

const maxStatusBytes = 16 << 10

var (
	reStatusTok = regexp.MustCompile(`^[a-z0-9_.-]{0,40}$`)
	reOrigin    = regexp.MustCompile(`^(created|takeover:[A-Za-z0-9@._-]{1,64}\.service)$`)
)

// ParseStatus validates raw for vpsID; ok=false for anything unexpected.
func ParseStatus(raw []byte, vpsID int) (NodesStatus, bool) {
	var d struct {
		Schema  string `json:"schema"`
		Version int    `json:"version"`
		VPSID   int    `json:"vps_id"`
		NodesStatus
	}
	if len(raw) > maxStatusBytes || json.Unmarshal(raw, &d) != nil || d.Schema != "homenet.node-status" || d.Version != 1 || d.VPSID != vpsID {
		return NodesStatus{}, false
	}
	if !reStamp.MatchString(d.GeneratedAt) || !deployPortOK(d.FrontPort) || !has([]string{"ufw", "firewalld", "nft", "iptables", "none"}, d.Firewall) || len(d.Nodes) > MaxExportNodes*2 {
		return NodesStatus{}, false
	}
	for _, l := range d.Legacy {
		if (l.Protocol != "vless-reality" && l.Protocol != "hysteria2" && l.Protocol != "vless-ws-tls") || !deployPortOK(l.Port) {
			return NodesStatus{}, false
		}
	}
	if d.Legacy == nil {
		d.Legacy = []LegacyNode{}
	}
	for _, n := range d.Nodes {
		if !reNodeMgrName.MatchString(n.Name) || !has(NodeProtos, n.Protocol) || !deployPortOK(n.Port) || (n.Transport != "tcp" && n.Transport != "udp") ||
			(n.Engine != "xray" && n.Engine != "sing-box") || !reStatusTok.MatchString(n.Version) || !reStatusTok.MatchString(n.State) ||
			(n.Cert != "" && n.Cert != "own" && n.Cert != "self") || !reOrigin.MatchString(n.Origin) {
			return NodesStatus{}, false
		}
	}
	return d.NodesStatus, true
}
