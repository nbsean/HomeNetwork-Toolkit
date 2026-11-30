package nezha

import "strings"

// Warning codes (structured, never carry token content).
const (
	WarnScopeExcessive = "pat_scope_excessive" // write/exec/delete scope, a wildcard or an admin user
	WarnScopeUnbounded = "pat_scope_unbounded" // the token is not limited to a server list
	WarnNotVisible     = "vps_not_visible"     // a whitelisted VPS is outside the token's server list
)

// Warning is one structured warning; VPSID is 0 when it is token-wide.
type Warning struct {
	Code  string `json:"code"`
	VPSID int    `json:"vps_id,omitempty"`
}

// whoami is the meta.whoami structuredContent subset.
type whoami struct {
	IsAdmin   bool     `json:"is_admin"`
	Scopes    []string `json:"scopes"`
	ServerIDs []int    `json:"server_ids"`
}

// excessiveScope reports a scope beyond read: any write/exec/delete verb,
// any wildcard ("nezha:*", "nezha:<resource>:*", "nezha:admin:*"), or an
// unknown shape (treated as excessive, fail-safe for a warning).
func excessiveScope(s string) bool {
	p := strings.Split(strings.TrimSpace(s), ":")
	if len(p) != 3 || p[0] != "nezha" {
		return true
	}
	return p[2] != "read" || p[1] == "admin"
}

// scopeWarnings is the R4 check: warn only, the pull continues read-only.
func scopeWarnings(w whoami, whitelist []int) []Warning {
	var out []Warning
	excessive := w.IsAdmin
	for _, s := range w.Scopes {
		excessive = excessive || excessiveScope(s)
	}
	if excessive {
		out = append(out, Warning{Code: WarnScopeExcessive})
	}
	if len(w.ServerIDs) == 0 {
		return append(out, Warning{Code: WarnScopeUnbounded})
	}
	for _, id := range whitelist {
		if !hasInt(w.ServerIDs, id) {
			out = append(out, Warning{Code: WarnNotVisible, VPSID: id})
		}
	}
	return out
}

func hasInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
