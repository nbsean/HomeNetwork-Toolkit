// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"encoding/json"
	"strings"
	"testing"
)

// B1 item 4: the per-action result models render exactly the frozen v2
// shapes (also pinned end to end by the v2-compat golden).
func TestActionResultModelsRenderFrozenShapes(t *testing.T) {
	n, yes := 2, true
	for _, c := range []struct {
		data map[string]any
		want string
	}{
		{DeployResult{SNIChanged: true}.Data(), `{"sni_changed":true}`},
		{CleanupResult{Mode: CleanupRemove, Protocol: DeployHy2, Removed: []string{DeployHy2}, ExportNodesLeft: 1}.Data(),
			`{"export_deleted":false,"export_nodes_left":1,"mode":"remove","protocol":"hysteria2","removed":["hysteria2"]}`},
		{CleanupResult{Mode: CleanupUninstall, Removed: []string{DeployHy2, "shared"}, ExportDeleted: true, RouterNodesLeft: &n, Hint: "delete_router_nodes_in_luci"}.Data(),
			`{"export_deleted":true,"export_nodes_left":0,"hint":"delete_router_nodes_in_luci","mode":"uninstall","protocol":null,"removed":["hysteria2","shared"],"router_nodes_left":2}`},
		{CleanupResult{Mode: CleanupRemove, Protocol: DeployProtocol, Removed: []string{}, ExportNodesLeft: -1}.Data(),
			`{"export_deleted":false,"export_nodes_left":null,"mode":"remove","protocol":"vless-reality","removed":[]}`},
		{RenewResult{Renewed: true, NotAfter: "2027-03-01T00:00:00Z", FingerprintMatch: &yes, LastResult: "renewed",
			Chain: []string{strings.Repeat("ab", 32)}}.Data(),
			`{"fingerprint":"abababababababab","fingerprint_match":true,"last_result":"renewed","not_after":"2027-03-01T00:00:00Z","renewed":true}`},
		{RenewResult{LastResult: "unknown"}.Data(),
			`{"fingerprint":null,"fingerprint_match":null,"last_result":"unknown","not_after":null,"renewed":false}`},
	} {
		if b, _ := json.Marshal(c.data); string(b) != c.want {
			t.Fatalf("got %s\nwant %s", b, c.want)
		}
	}
}
