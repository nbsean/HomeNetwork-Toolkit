// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

// Per-action result models (v1.3 B1). Each VPS action has its own result
// struct; Data() renders the task_status "result" object. RenewResult (B3b)
// and NodesResult (v2.3.0) are the shapes of the two remaining VPS actions.

// RenewResult is the result of a vps_renew task (B3b, renew.go): whether
// the VPS-side certificate was renewed, its expiry (UTC stamp, "" =
// unknown), the script's closed last_result token, the installed chain's
// sha256 list (leaf first; only its 16-hex prefix is ever rendered) and
// whether the router's ca_sha256 pins are in that chain (nil = no pin).
type RenewResult struct {
	Renewed          bool
	NotAfter         string
	FingerprintMatch *bool
	LastResult, Host string
	Chain            []string
}

// Data is the B3b shape {renewed, not_after, fingerprint_match,
// fingerprint, last_result}: not_after, fingerprint_match and fingerprint
// are null when unknown.
func (r RenewResult) Data() map[string]any {
	var na, fm, fp any
	if r.NotAfter != "" {
		na = r.NotAfter
	}
	if r.FingerprintMatch != nil {
		fm = *r.FingerprintMatch
	}
	if len(r.Chain) > 0 {
		fp = r.Chain[0][:16]
	}
	return map[string]any{"renewed": r.Renewed, "not_after": na, "fingerprint_match": fm, "fingerprint": fp, "last_result": r.LastResult}
}
