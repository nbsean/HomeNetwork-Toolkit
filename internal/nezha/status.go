// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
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
	Name      string            `json:"name"`
	Protocol  string            `json:"protocol"`
	Port      int               `json:"port"`
	Transport string            `json:"transport"`
	Shared    bool              `json:"shared"`
	Source    string            `json:"source"`
	Engine    string            `json:"engine"`
	Version   string            `json:"version"`
	State     string            `json:"state"`
	Group     string            `json:"group"`
	Actions   []string          `json:"actions"`
	Blocked   map[string]string `json:"blocked"`
	ID        string            `json:"id,omitempty"`              // v4.0.0 stable discovery id (third party)
	Preview   *ArchivePreview   `json:"archive_preview,omitempty"` // v4.0.0 archive confirmation
}

// ArchivePreview is the read-only preview shown before archiving a third-party node.
type ArchivePreview struct {
	ID        string   `json:"id"`
	Members   []string `json:"members"`
	Type      string   `json:"type"`
	Unit      string   `json:"unit,omitempty"`
	Container string   `json:"container,omitempty"`
	Files     []string `json:"files"`
	Warnings  []string `json:"warnings,omitempty"`
}

// CandidateStatus is a config-only candidate (v4.0.0): never importable.
type CandidateStatus struct {
	Source     string `json:"source"`
	File       string `json:"file,omitempty"`
	Name       string `json:"name,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Port       int    `json:"port"`
	Reason     string `json:"reason"`
	ReasonText Label  `json:"reason_text"`
}

// ArchiveStatus is one recoverable archive (v4.0.0); restoring it is a task.
type ArchiveStatus struct {
	ID        string   `json:"id"`
	CreatedAt string   `json:"created_at"`
	Status    string   `json:"status"`
	Type      string   `json:"type"`
	Members   []string `json:"members"`
	Files     int      `json:"files"`
	Unit      string   `json:"unit,omitempty"`
	Container string   `json:"container,omitempty"`
}

// NodeLabels are the bilingual labels the VPS supplies for the v4.0.0 states.
type NodeLabels struct {
	CandidatesTitle Label            `json:"candidates_title"`
	ArchivesTitle   Label            `json:"archives_title"`
	Candidate       Label            `json:"candidate"`
	Archive         Label            `json:"archive"`
	RestoreArchive  Label            `json:"restore_archive"`
	Files           Label            `json:"files"`
	ArchiveHint     Label            `json:"archive_hint"`
	RestoreHint     Label            `json:"restore_hint"`
	States          map[string]Label `json:"states,omitempty"`
	Actions         map[string]Label `json:"actions,omitempty"`
	Whys            map[string]Label `json:"whys,omitempty"`
	Hints           map[string]Label `json:"hints,omitempty"`
	Texts           map[string]Label `json:"texts,omitempty"`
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
	Version     int               `json:"version"`
	GeneratedAt string            `json:"generated_at"`
	FrontPort   int               `json:"front_port"`
	Firewall    string            `json:"firewall"`
	Nodes       []NodeStatus      `json:"nodes"`
	Groups      []GroupStatus     `json:"groups"`
	Forms       *Forms            `json:"forms,omitempty"`
	Candidates  []CandidateStatus `json:"candidates,omitempty"`
	Archives    []ArchiveStatus   `json:"archives,omitempty"`
	Labels      *NodeLabels       `json:"labels,omitempty"`
}

// FieldTypes are the input types the router can check (CheckField).
var FieldTypes = []string{"name", "region", "port", "host", "dest", "path", "enum", "flag"}

const maxStatusBytes = 48 << 10

var (
	reStatusTok = regexp.MustCompile(`^[a-z0-9_.-]{0,40}$`)
	reGroupID   = regexp.MustCompile(`^g[0-9a-f]{10}$`)
	reNodeID    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	reArchiveID = regexp.MustCompile(`^a[0-9a-f]{12}$`)
	reHex64     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reFieldKey  = regexp.MustCompile(`^[a-z]{1,12}$`)
	nodeSources = []string{"docker", "host", "third"}
	nodeActs    = []string{"edit", "remove", "takeover", "restore", "ignore", "archive"}
	statusProto = append(append([]string(nil), NodeProtos...), "vmess")
)

func labelOK(l Label) bool { return labelOKCap(l, 160) }

// labelLongOK is labelOK for a hint or dialog sentence: the same alphabet,
// but long enough for one or two full explanations (the VPS sends both zh/en).
func labelLongOK(l Label) bool { return labelOKCap(l, 512) }

func labelOKCap(l Label, max int) bool {
	ok := func(s string) bool {
		return s != "" && len(s) <= max && utf8.ValidString(s) && !containsAny(s, "<>\"'`\\")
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
		if _, known := nodeKeyOK[f.Key]; !known {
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

// nodeKeyOK: form keys the router accepts (the option names of add / edit).
var nodeKeyOK = map[string]bool{"name": true, "region": true, "port": true, "sni": true, "dest": true, "host": true,
	"path": true, "transport": true, "rotate": true}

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
func containsControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func previewOK(p ArchivePreview) bool {
	if !reArchiveID.MatchString(p.ID) || len(p.Members) > MaxExportNodes || len(p.Files) > 8 || len(p.Warnings) > 8 ||
		(p.Type != "systemd" && p.Type != "docker" && p.Type != "process") ||
		len(p.Unit) > 512 || (p.Unit != "" && !filePathOK(p.Unit)) ||
		(p.Container != "" && !reHex64.MatchString(p.Container)) {
		return false
	}
	for _, m := range p.Members {
		if !reNodeName.MatchString(m) {
			return false
		}
	}
	for _, f := range p.Files {
		if !filePathOK(f) {
			return false
		}
	}
	for _, w := range p.Warnings {
		if !reStatusTok.MatchString(w) && !strings.HasPrefix(w, "missing:") {
			return false
		}
	}
	return true
}

func filePathOK(s string) bool {
	return len(s) > 0 && len(s) <= 512 && strings.HasPrefix(s, "/") && !strings.Contains(s, "..") &&
		!containsControl(s) && !containsAny(s, "<>\"'`\\")
}

func ParseStatus(raw []byte, vpsID int) (NodesStatus, bool) {
	var d struct {
		Schema string `json:"schema"`
		VPSID  int    `json:"vps_id"`
		NodesStatus
	}
	if len(raw) > maxStatusBytes || json.Unmarshal(raw, &d) != nil || d.Schema != "homenet.node-status" || d.Version != 2 || d.VPSID != vpsID {
		return NodesStatus{}, false
	}
	if !reStamp.MatchString(d.GeneratedAt) || !deployPortOK(d.FrontPort) || !slices.Contains([]string{"ufw", "firewalld", "nft", "iptables", "none"}, d.Firewall) ||
		len(d.Nodes) > MaxExportNodes*4 || len(d.Groups) > 32 || !formsOK(d.Forms) {
		return NodesStatus{}, false
	}
	for _, n := range d.Nodes {
		if !reNodeName.MatchString(n.Name) || !slices.Contains(statusProto, n.Protocol) || n.Port < 0 || n.Port > 65535 ||
			(n.Transport != "tcp" && n.Transport != "udp") || !slices.Contains(nodeSources, n.Source) ||
			!reStatusTok.MatchString(n.Engine) || !reStatusTok.MatchString(n.Version) || !reStatusTok.MatchString(n.State) ||
			(n.Group != "" && !reGroupID.MatchString(n.Group)) || len(n.Actions) > len(nodeActs) || len(n.Blocked) > len(nodeActs) ||
			(n.ID != "" && !reNodeID.MatchString(n.ID)) {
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
		if n.Preview != nil && !previewOK(*n.Preview) {
			return NodesStatus{}, false
		}
	}
	for _, c := range d.Candidates {
		if c.Source != "docker" && c.Source != "disk" && c.Source != "systemd" && c.Source != "proc" ||
			!reStatusTok.MatchString(c.Protocol) || c.Port < 0 || c.Port > 65535 ||
			!reStatusTok.MatchString(c.Reason) || !labelOK(c.ReasonText) ||
			len(c.File) > 512 || len(c.Name) > 80 || containsControl(c.File) || containsControl(c.Name) {
			return NodesStatus{}, false
		}
	}
	if len(d.Candidates) > MaxExportNodes*2 || len(d.Archives) > 64 {
		return NodesStatus{}, false
	}
	for _, a := range d.Archives {
		if !reArchiveID.MatchString(a.ID) || !reStamp.MatchString(a.CreatedAt) ||
			(a.Status != "archived" && a.Status != "failed") ||
			(a.Type != "systemd" && a.Type != "docker" && a.Type != "process") ||
			a.Files < 0 || a.Files > 100 || len(a.Unit) > 512 || (a.Unit != "" && !filePathOK(a.Unit)) ||
			(a.Container != "" && !reHex64.MatchString(a.Container)) || len(a.Members) > MaxExportNodes {
			return NodesStatus{}, false
		}
		for _, m := range a.Members {
			if !reNodeName.MatchString(m) {
				return NodesStatus{}, false
			}
		}
	}
	if d.Labels != nil {
		for _, l := range []Label{d.Labels.CandidatesTitle, d.Labels.ArchivesTitle, d.Labels.Candidate,
			d.Labels.Archive, d.Labels.RestoreArchive, d.Labels.Files} {
			if !labelOK(l) {
				return NodesStatus{}, false
			}
		}
		for _, m := range []map[string]Label{d.Labels.States, d.Labels.Actions, d.Labels.Whys} {
			if len(m) > 32 {
				return NodesStatus{}, false
			}
			for k, l := range m {
				if !reStatusTok.MatchString(k) || !labelOK(l) {
					return NodesStatus{}, false
				}
			}
		}
		for _, m := range []map[string]Label{d.Labels.Hints, d.Labels.Texts} {
			if len(m) > 32 {
				return NodesStatus{}, false
			}
			for k, l := range m {
				if !reStatusTok.MatchString(k) || !labelLongOK(l) {
					return NodesStatus{}, false
				}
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
