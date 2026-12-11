// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux

package surface

import (
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
)

// Removing a current managed node uses the same packaged manager as listing it.
func TestNodeRemovalUsesNodeManager(t *testing.T) {
	remove := nezha.NodesRequest(7, "remove", nezha.NodeOptions{})
	if remove.ScriptPath() != nezha.NodesRequest(7, "list", nezha.NodeOptions{}).ScriptPath() || remove.ScriptPath() != nezha.NodesScriptRel {
		t.Fatal("node removal must use the node manager")
	}
}
