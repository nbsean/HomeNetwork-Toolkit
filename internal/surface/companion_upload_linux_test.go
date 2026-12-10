// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux

package surface

import (
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
)

// Eval PR 1: only removing a legacy one-click node makes node-manager.sh run
// deploy-node.sh, so only that node action carries the companion script. The
// other seven node actions (and every non-nodes mode) must be able to load and
// upload just their own script, including when deploy-node.sh is absent from
// the router.
func TestNeedsDeployCompanion(t *testing.T) {
	for _, action := range []string{"list", "add", "edit", "remove", "takeover", "restore", "front", "upgrade"} {
		req := nezha.NodesRequest(7, action, nezha.NodeOptions{})
		want := action == "remove"
		if got := needsDeployCompanion(req); got != want {
			t.Fatalf("node action %q: needsDeployCompanion = %v, want %v", action, got, want)
		}
	}
	for _, mode := range []string{"", nezha.DiscoverMode, nezha.RenewMode, nezha.CleanupUninstall, nezha.CleanupRemove} {
		req := nezha.DeployRequest{VPSID: 7, Mode: mode, NodeAction: "remove"}
		if needsDeployCompanion(req) {
			t.Fatalf("mode %q: needsDeployCompanion = true, want false", mode)
		}
	}
	// a nodes request without an action (a malformed one) still must not try to
	// read the companion before validation rejects it
	if needsDeployCompanion(nezha.DeployRequest{VPSID: 7, Mode: nezha.NodesMode}) {
		t.Fatal("nodes request without an action must not need the companion")
	}
}
