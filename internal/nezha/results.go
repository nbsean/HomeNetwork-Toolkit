// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

// Per-action result models (v1.3 B1). Each VPS action has its own result
// struct; Data() renders the task_status "result" object. The deploy and
// cleanup shapes are frozen by the v2-compat golden (luci 1.0.0-18 reads
// them); only additive keys may ever be added. RenewResult is the B3
// model only: no runner produces it yet.

// DeployResult is the result of a vps_deploy task.
type DeployResult struct {
	SNIChanged bool // a regenerated hysteria2 set: clients must re-import
}

// Data is the frozen v2 shape {sni_changed}.
func (r DeployResult) Data() map[string]any { return map[string]any{"sni_changed": r.SNIChanged} }

// CleanupResult is the result of a vps_cleanup task. Protocol is "" for
// uninstall (rendered null); ExportNodesLeft < 0 means the script output
// did not tell (rendered null). RouterNodesLeft / Hint are filled by the
// router-side runner after a successful cleanup.
type CleanupResult struct {
	Mode, Protocol  string
	Removed         []string
	ExportDeleted   bool
	ExportNodesLeft int
	RouterNodesLeft *int
	Hint            string
}

// Data is the frozen v2 shape {mode, protocol, removed, export_deleted,
// export_nodes_left[, router_nodes_left][, hint]}.
func (r CleanupResult) Data() map[string]any {
	removed := make([]any, 0, len(r.Removed))
	for _, p := range r.Removed {
		removed = append(removed, p)
	}
	var proto, left any
	if r.Protocol != "" {
		proto = r.Protocol
	}
	if r.ExportNodesLeft >= 0 {
		left = r.ExportNodesLeft
	}
	m := map[string]any{"mode": r.Mode, "protocol": proto, "removed": removed,
		"export_deleted": r.ExportDeleted, "export_nodes_left": left}
	if r.RouterNodesLeft != nil {
		m["router_nodes_left"] = *r.RouterNodesLeft
	}
	if r.Hint != "" {
		m["hint"] = r.Hint
	}
	return m
}

// RenewResult is the B3 vps_renew result model (model only): whether the
// VPS-side certificate was renewed, its expiry (UTC stamp) and whether
// the returned fingerprint matched the stored pin.
type RenewResult struct {
	Renewed          bool
	NotAfter         string
	FingerprintMatch bool
}

// Data is the planned B3 shape {renewed, not_after, fingerprint_match}.
func (r RenewResult) Data() map[string]any {
	return map[string]any{"renewed": r.Renewed, "not_after": r.NotAfter, "fingerprint_match": r.FingerprintMatch}
}
