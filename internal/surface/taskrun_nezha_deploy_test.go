// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
)

// B1 carry-over (a): after `--remove <protocol>` only the router nodes of
// that protocol count toward router_nodes_left; uninstall ("") counts every
// node imported from the VPS. Nodes of other VPSes never count.
func TestRouterNodesLeftCountsOnlyRemovedProtocol(t *testing.T) {
	export := []nezha.NodeMeta{{Name: "jp1", Region: "JP", Protocol: "vless-reality"},
		{Name: "jp2", Region: "JP", Protocol: "hysteria2"}, {Name: "jp3", Region: "JP", Protocol: "hysteria2"}}
	doc := map[string]any{"self_nodes": []any{
		map[string]any{"id": nezha.NodeID(7, "jp1")}, map[string]any{"id": nezha.NodeID(7, "jp2")},
		map[string]any{"id": nezha.NodeID(7, "jp3")}, map[string]any{"id": nezha.NodeID(8, "jp2")},
		map[string]any{"id": "manual"},
	}}
	for proto, want := range map[string]int{"vless-reality": 1, "hysteria2": 2, "": 3, "anytls": 0} {
		if got := countRouterNodes(doc, 7, export, proto); got != want {
			t.Fatalf("%q: %d, want %d", proto, got, want)
		}
	}
	if countRouterNodes(map[string]any{}, 7, export, "") != 0 {
		t.Fatal("no self_nodes")
	}
}
