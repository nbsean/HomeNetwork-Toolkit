// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"unicode/utf8"
)

// Node status (v2.3.0): /etc/homenet-export/status.v1.json written by
// node-manager.sh, read by the same read-only pull (fs.read) after the
// export. It carries no credential. Version 2 lists every node of the VPS
// (source docker / host / third), the owner groups of third-party nodes,
// the per-node actions with the reason of each unavailable one, and the
// forms of the new-node and edit dialogs (typed fields with zh / en labels).
// Every field is checked against a closed alphabet; field types outside
// FieldTypes reject the whole file. An unreadable or invalid file is simply
// not shown (the export pull is unaffected).

// NodeStatus is one node of the VPS.
type NodeStatus struct {
	VerifyPending bool              `json:"verify_pending,omitempty"`
	ExportLimited bool              `json:"export_limited,omitempty"`
	CertExpires   int64             `json:"cert_expires,omitempty"`
	RenewResult   string            `json:"renew_result,omitempty"`
	Name          string            `json:"name"`
	Protocol      string            `json:"protocol"`
	Port          int               `json:"port"`
	Transport     string            `json:"transport"`
	Shared        bool              `json:"shared"`
	Source        string            `json:"source"`
	Engine        string            `json:"engine"`
	Version       string            `json:"version"`
	State         string            `json:"state"`
	Group         string            `json:"group"`
	Actions       []string          `json:"actions"`
	Blocked       map[string]string `json:"blocked"`
}

// GroupStatus is the owner of third-party nodes (a service, a container or
// a process): acting on one member acts on all.
type GroupStatus struct {
	ID      string         `json:"id"`
	Type    string         `json:"type"`
	Kind    string         `json:"kind"`
	Members []string       `json:"members"`
	Others  []OtherInbound `json:"others"`
	State   string         `json:"state"`
}

// OtherInbound is an inbound of a group that is not a usable node.
type OtherInbound struct {
	Protocol string `json:"protocol"`
	Port     string `json:"port"`
}

// Label is a zh / en text.
type Label struct {
	ZH string `json:"zh"`
	EN string `json:"en"`
}

// FormField is one typed input of a form.
type FormField struct {
	Key      string   `json:"key"`
	Type     string   `json:"type"`
	Required bool     `json:"required"`
	Options  []string `json:"options,omitempty"`
	Label    Label    `json:"label"`
}

// FormProto is one protocol of a deploy method.
type FormProto struct {
	ID     string      `json:"id"`
	Label  Label       `json:"label"`
	Fields []FormField `json:"fields"`
}

// FormMethod is one deploy method (docker / host).
type FormMethod struct {
	ID        string      `json:"id"`
	Label     Label       `json:"label"`
	Note      Label       `json:"note"`
	Protocols []FormProto `json:"protocols"`
}

// Forms are the dialogs the console renders from the VPS.
type Forms struct {
	Methods []FormMethod           `json:"methods"`
	Edit    map[string][]FormField `json:"edit"`
}

// NodesStatus is the validated status document.
type NodesStatus struct {
	ExportSHA   string        `json:"export_sha256,omitempty"`
	Version     int           `json:"version"`
	GeneratedAt string        `json:"generated_at"`
	FrontPort   int           `json:"front_port"`
	Firewall    string        `json:"firewall"`
	Nodes       []NodeStatus  `json:"nodes"`
	Groups      []GroupStatus `json:"groups"`
	Forms       *Forms        `json:"forms,omitempty"`
}

// FieldTypes are the input types the router can check (CheckField).
var FieldTypes = []string{"name", "region", "port", "host", "dest", "path", "enum", "flag"}

const maxStatusBytes = 48 << 10

var (
	reStatusTok = regexp.MustCompile(`^[a-z0-9_.-]{0,40}$`)
	reGroupID   = regexp.MustCompile(`^g[0-9a-f]{10}$`)
	reFieldKey  = regexp.MustCompile(`^[a-z]{1,12}$`)
	nodeSources = []string{"docker", "host", "third"}
	nodeActs    = []string{"edit", "remove", "takeover", "restore"}
	// Form keys exclude method and proto, which are selected separately.
	nodeFormKeys = []string{"name", "region", "port", "sni", "dest", "host", "path", "transport", "rotate"}
)

func labelOK(l Label) bool {
	ok := func(s string) bool {
		return s != "" && len(s) <= 160 && utf8.ValidString(s) && !containsAny(s, "<>\"'`\\")
	}
	return ok(l.ZH) && ok(l.EN)
}

func containsAny(s, chars string) bool {
	for _, c := range chars {
		for _, x := range s {
			if x == c {
				return true
			}
		}
	}
	return false
}

func fieldsOK(fs []FormField) bool {
	if len(fs) == 0 || len(fs) > 12 {
		return false
	}
	for _, f := range fs {
		if !reFieldKey.MatchString(f.Key) || !slices.Contains(FieldTypes, f.Type) || !labelOK(f.Label) || len(f.Options) > 8 {
			return false
		}
		if !slices.Contains(nodeFormKeys, f.Key) {
			return false
		}
		for _, o := range f.Options {
			if !reStatusTok.MatchString(o) || o == "" {
				return false
			}
		}
		if (f.Type == "enum") != (len(f.Options) > 0) {
			return false
		}
	}
	return true
}

func formsOK(f *Forms) bool {
	if f == nil {
		return true
	}
	if len(f.Methods) == 0 || len(f.Methods) > 4 || len(f.Edit) > 8 {
		return false
	}
	for _, m := range f.Methods {
		if (m.ID != "docker" && m.ID != "host") || !labelOK(m.Label) || !labelOK(m.Note) || len(m.Protocols) == 0 || len(m.Protocols) > 8 {
			return false
		}
		for _, p := range m.Protocols {
			if !slices.Contains(NodeProtos, p.ID) || !labelOK(p.Label) || !fieldsOK(p.Fields) {
				return false
			}
		}
	}
	for p, fs := range f.Edit {
		if !slices.Contains(NodeProtos, p) || !fieldsOK(fs) {
			return false
		}
	}
	return true
}

// ParseStatus validates raw for vpsID; ok=false for anything unexpected.
func ParseStatus(raw []byte, vpsID int) (NodesStatus, bool) {
	var d struct {
		Schema string `json:"schema"`
		VPSID  int    `json:"vps_id"`
		NodesStatus
	}
	if len(raw) > maxStatusBytes || json.Unmarshal(raw, &d) != nil || d.Schema != "homenet.node-status" || d.Version != 2 || d.VPSID != vpsID {
		return NodesStatus{}, false
	}
	if h := d.ExportSHA; h != "" && h != "empty" {
		if _, err := hex.DecodeString(h); len(h) != 64 || err != nil {
			return NodesStatus{}, false
		}
	}
	if !reStamp.MatchString(d.GeneratedAt) || !deployPortOK(d.FrontPort) || !slices.Contains([]string{"ufw", "firewalld", "nft", "iptables", "none"}, d.Firewall) ||
		len(d.Nodes) > MaxExportNodes*4 || len(d.Groups) > 32 || !formsOK(d.Forms) {
		return NodesStatus{}, false
	}
	for _, n := range d.Nodes {
		// Existing vmess nodes may appear in status, but cannot be created.
		if n.CertExpires < 0 || n.CertExpires > 253402300799 || !slices.Contains([]string{"", "issued", "renewed", "unchanged", "client_failed", "rolled_back"}, n.RenewResult) ||
			!reNodeName.MatchString(n.Name) || (n.Protocol != "vmess" && !slices.Contains(NodeProtos, n.Protocol)) || n.Port < 0 || n.Port > 65535 ||
			(n.Transport != "tcp" && n.Transport != "udp") || !slices.Contains(nodeSources, n.Source) ||
			!reStatusTok.MatchString(n.Engine) || !reStatusTok.MatchString(n.Version) || !reStatusTok.MatchString(n.State) ||
			(n.Group != "" && !reGroupID.MatchString(n.Group)) || len(n.Actions) > len(nodeActs) || len(n.Blocked) > len(nodeActs) {
			return NodesStatus{}, false
		}
		for _, a := range n.Actions {
			if !slices.Contains(nodeActs, a) {
				return NodesStatus{}, false
			}
		}
		for a, why := range n.Blocked {
			if !slices.Contains(nodeActs, a) || !reStatusTok.MatchString(why) {
				return NodesStatus{}, false
			}
		}
	}
	for _, g := range d.Groups {
		if !reGroupID.MatchString(g.ID) || !slices.Contains([]string{"systemd", "docker", "process", ""}, g.Type) ||
			!reStatusTok.MatchString(g.Kind) || !reStatusTok.MatchString(g.State) || len(g.Members) > MaxExportNodes || len(g.Others) > 16 {
			return NodesStatus{}, false
		}
		for _, m := range g.Members {
			if !reNodeName.MatchString(m) {
				return NodesStatus{}, false
			}
		}
		for _, o := range g.Others {
			if !reStatusTok.MatchString(o.Protocol) || !reStatusTok.MatchString(o.Port) {
				return NodesStatus{}, false
			}
		}
	}
	return d.NodesStatus, true
}
