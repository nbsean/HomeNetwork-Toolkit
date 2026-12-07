package surface

import (
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v2.3.0 (vps_nodes runner, no txn): the router copy of a node removed on the VPS (task_start_vps_nodes
// remove). Under .cfg.lock: the self_nodes entry (id nezha.NodeID) leaves
// intent.json first, then its vault credential; nothing is compiled or
// applied. A node still listed in a landing pool is kept and reported, so a
// pool never silently loses a member (the operator edits the pool first).
//
// Result tokens: "removed", "not_imported", "in_pool", "error".

func removeRouterNode(vpsID int, name string) string {
	id := nezha.NodeID(vpsID, name)
	res := withVault(func(tx *cfgTx) map[string]any {
		cur, err := intent.Load(tx.dir, tx.st)
		if err != nil || !cur.Present || !cur.Valid {
			return map[string]any{"r": "error"}
		}
		nodes, _ := cur.Doc["self_nodes"].([]any)
		kept := make([]any, 0, len(nodes))
		found := false
		for _, x := range nodes {
			m, _ := x.(map[string]any)
			if s, _ := m["id"].(string); s == id {
				found = true
				continue
			}
			kept = append(kept, x)
		}
		if !found {
			return map[string]any{"r": "not_imported"}
		}
		pools, _ := cur.Doc["self_pools"].([]any)
		for _, p := range pools {
			pm, _ := p.(map[string]any)
			members, _ := pm["members"].([]any)
			for _, mem := range members {
				if s, _ := mem.(string); s == id {
					return map[string]any{"r": "in_pool"}
				}
			}
		}
		doc := map[string]any{}
		for k, v := range cur.Doc {
			doc[k] = v
		}
		doc["self_nodes"] = kept
		v := intent.Validate(doc, tx.st)
		if len(v.Errors) > 0 {
			return map[string]any{"r": "in_pool"} // still referenced elsewhere (e.g. a relay via)
		}
		if err := nezhaSaveIntent(tx.dir, v.Doc, cur.Revision+1); err != nil {
			return map[string]any{"r": "error"}
		}
		if t, ok := tx.st.TypeOf(id); ok && t == vault.TypeNode {
			_ = tx.st.Delete(id)
			if e := tx.save(); e != nil {
				return map[string]any{"r": "error"} // intent already clean; an orphan credential is harmless
			}
		}
		return map[string]any{"r": "removed"}
	})
	if s, ok := res["r"].(string); ok {
		return s
	}
	return "error"
}
