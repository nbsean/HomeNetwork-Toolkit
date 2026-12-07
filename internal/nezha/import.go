package nezha

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Import planning for nezha_import: the cached, re-validated export of one
// VPS becomes vault "node" credentials plus intent self_nodes[] entries
// (mode direct). The caller writes secrets.yaml first, then intent.json,
// under .cfg.lock; nothing is compiled or applied.

// NodeID is the deterministic self_node id and vault ref of one exported
// node: "nz" + the first 10 hex digits of sha256("<vps_id>/<name>").
func NodeID(vpsID int, name string) string {
	sum := sha256.Sum256([]byte(strconv.Itoa(vpsID) + "/" + name))
	return "nz" + hex.EncodeToString(sum[:])[:10]
}

// Planned is one node to import.
type Planned struct {
	ID   string
	Node Node
}

// Plan selects names (all nodes when empty); unknown names fail with ok=false.
func Plan(e Export, names []string) ([]Planned, bool) {
	var out []Planned
	for _, n := range e.Nodes {
		if len(names) == 0 || slices.Contains(names, n.Name) {
			out = append(out, Planned{ID: NodeID(e.VPSID, n.Name), Node: n})
		}
	}
	for _, want := range names {
		found := false
		for _, p := range out {
			found = found || p.Node.Name == want
		}
		if !found {
			return nil, false
		}
	}
	return out, len(out) > 0
}

// Cred is the vault credential of a planned node.
func (p Planned) Cred() vault.Cred {
	f := map[string]string{}
	for k, v := range p.Node.Fields {
		f[k] = v
	}
	return vault.Cred{Type: vault.TypeNode, Fields: f}
}

// MergeSelfNodes replaces or appends the planned entries in doc's
// self_nodes and returns the new document (doc itself is not modified).
// v2.3.2: an entry that already exists keeps what the operator set on the
// router (mode, via, label); only region and node_ref come from the VPS.
func MergeSelfNodes(doc map[string]any, plan []Planned) map[string]any {
	out := map[string]any{}
	for k, v := range doc {
		out[k] = v
	}
	byID := map[string]map[string]any{}
	for _, p := range plan {
		byID[p.ID] = map[string]any{"id": p.ID, "region": p.Node.Region, "node_ref": p.ID, "mode": "direct", "via": nil, "label": p.Node.Name}
	}
	var nodes []any
	old, _ := doc["self_nodes"].([]any)
	for _, x := range old {
		m, _ := x.(map[string]any)
		id, _ := m["id"].(string)
		if repl, hit := byID[id]; hit {
			for _, k := range []string{"mode", "via", "label"} {
				if v, set := m[k]; set {
					repl[k] = v
				}
			}
			nodes = append(nodes, repl)
			delete(byID, id)
			continue
		}
		nodes = append(nodes, x)
	}
	for _, p := range plan {
		if e, left := byID[p.ID]; left {
			nodes = append(nodes, e)
		}
	}
	out["self_nodes"] = nodes
	return out
}
