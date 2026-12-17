package nezha

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// State is the sole publication point. A refresh writes an inactive export
// first. Until state.json is replaced, readers still see the old generation.
// Unversioned exports are the pre-upgrade layout.
// Directories 0700, files 0600, atomic replace, a symlink or non-regular
// entry anywhere on the path is refused (platform helpers use Lstat). The
// cache holds no credential: the export file is the validated client-side
// node document (on the plaintext exemption list), the state is metadata.

// Per-VPS status values (online / offline / unknown).
const (
	StatusOnline  = "online"
	StatusOffline = "offline"
	StatusUnknown = "unknown"
)

// Task result codes.
const (
	ResultOK      = "NEZHA_OK"
	ResultPartial = "NEZHA_PARTIAL"
	ResultUnknown = "NEZHA_UNKNOWN"
)

const maxStateBytes = 64 << 10

// NodeMeta is the non-secret summary of one exported node.
type NodeMeta struct {
	Name     string `json:"name"`
	Region   string `json:"region"`
	Protocol string `json:"protocol"`
}

// ExportMeta describes the cached export of one VPS.
type ExportMeta struct {
	Slot              uint8      `json:"slot,omitempty"`
	Digest            string     `json:"digest,omitempty"`
	NodesSHA256Prefix string     `json:"nodes_sha256_prefix"`
	GeneratedAt       string     `json:"generated_at"`
	FetchedAt         string     `json:"fetched_at"`
	Nodes             []NodeMeta `json:"nodes"`
}

// VPS is the state of one whitelisted server.
type VPS struct {
	VPSID       int         `json:"vps_id"`
	Status      string      `json:"status"`
	Reason      string      `json:"reason,omitempty"`
	LastPullAt  string      `json:"last_pull_at,omitempty"`
	LastOKAt    string      `json:"last_ok_at,omitempty"`
	ExportFresh bool        `json:"export_fresh"`
	Reject      string      `json:"export_reject,omitempty"`
	Export      *ExportMeta `json:"export"`
	// Nodes (v2.3.0): the managed-node status of node-manager.sh (no credential); nil when absent.
	Nodes *NodesStatus `json:"nodes,omitempty"`
}

// State is state.json.
type State struct {
	SchemaVersion int       `json:"schema_version"`
	PulledAt      string    `json:"pulled_at,omitempty"`
	ResultCode    string    `json:"result_code,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	Warnings      []Warning `json:"warnings"`
	VPS           []VPS     `json:"vps"`
}

// CacheDir is <etc>/cache/nezha.
func CacheDir(etc string) string { return filepath.Join(etc, "cache", "nezha") }

func statePath(etc string) string { return filepath.Join(CacheDir(etc), "state.json") }

// ExportFile is the cached export of one VPS.
func ExportFile(etc string, id int) string {
	st, _ := LoadState(etc)
	v, _ := st.Find(id)
	return exportPath(etc, id, v.Export)
}

func exportPath(etc string, id int, m *ExportMeta) string {
	suffix := ""
	if m != nil && m.Slot != 0 {
		suffix = "." + strconv.Itoa(int(m.Slot))
	}
	return filepath.Join(CacheDir(etc), "export-"+strconv.Itoa(id)+suffix+".json")
}

// ensureCache creates etc/cache/nezha as 0700 directories (no symlinks).
func ensureCache(etc string) error {
	for _, d := range []string{etc, filepath.Join(etc, "cache"), CacheDir(etc)} {
		if err := platform.EnsurePrivateDir(d); err != nil {
			return err
		}
	}
	return nil
}

// LoadState reads state.json without writing anything; a missing cache is
// an empty state.
func LoadState(etc string) (State, error) {
	st := State{SchemaVersion: 1, Warnings: []Warning{}, VPS: []VPS{}}
	b, err := platform.ReadRegularFile(statePath(etc), maxStateBytes)
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if json.Unmarshal(b, &st) != nil || st.SchemaVersion != 1 {
		return State{SchemaVersion: 1, Warnings: []Warning{}, VPS: []VPS{}}, errors.New("state unreadable")
	}
	return st, nil
}

func saveState(etc string, st State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if len(b) >= maxStateBytes {
		return errors.New("state too large")
	}
	return platform.WritePrivateIfChanged(statePath(etc), append(b, '\n'))
}

// ReadExport returns the cached, re-validated export of one VPS.
func ReadExport(etc string, id int) (Export, string, error) {
	st, err := LoadState(etc)
	if err != nil {
		return Export{}, "", err
	}
	return st.ReadExport(etc, id)
}

// Use the same state snapshot for the list and its import availability.
func (st State) ReadExport(etc string, id int) (Export, string, error) {
	v, ok := st.Find(id)
	if ok && v.Export == nil && v.LastOKAt != "" {
		return Export{}, "", os.ErrNotExist
	}
	b, err := platform.ReadRegularFile(exportPath(etc, id, v.Export), MaxExportBytes)
	if err != nil {
		return Export{}, "", err
	}
	e, reason := ParseExport(b, id)
	if m := v.Export; reason == "" && m != nil {
		if m.Slot > 2 || m.Slot != 0 && m.Digest != e.SHA256 || m.NodesSHA256Prefix != "" && m.NodesSHA256Prefix != e.SHA256[:12] || m.GeneratedAt != "" && m.GeneratedAt != e.GeneratedAt {
			return Export{}, RejectTransport, nil
		}
	}
	return e, reason, nil
}

// Find returns the state entry of id.
func (s State) Find(id int) (VPS, bool) {
	for _, v := range s.VPS {
		if v.VPSID == id {
			return v, true
		}
	}
	return VPS{}, false
}

func exportMeta(e Export, fetched string) *ExportMeta {
	m := &ExportMeta{NodesSHA256Prefix: e.SHA256[:12], GeneratedAt: e.GeneratedAt, FetchedAt: fetched, Nodes: []NodeMeta{}}
	for _, n := range e.Nodes {
		m.Nodes = append(m.Nodes, NodeMeta{Name: n.Name, Region: n.Region, Protocol: n.Fields["protocol"]})
	}
	return m
}
