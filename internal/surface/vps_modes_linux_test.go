// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux

package surface

import (
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
)

// v3.0.0: the one-click deploy mode (empty Mode) and any unknown mode have no task
// action, so a request in that shape can never be routed to a cleanup run.
func TestRetiredOrUnknownVPSModeHasNoAction(t *testing.T) {
	for _, mode := range []string{"", "deploy", "bogus", "uninstal"} {
		if got := vpsActionOf(mode); got != "" {
			t.Fatalf("mode %q maps to action %q, want none", mode, got)
		}
	}
	for mode, want := range map[string]string{
		nezha.CleanupRemove: "vps_cleanup", nezha.CleanupUninstall: "vps_cleanup",
		nezha.RenewMode: "vps_renew", nezha.DiscoverMode: "vps_discover", nezha.NodesMode: "vps_nodes",
	} {
		if got := vpsActionOf(mode); got != want {
			t.Fatalf("mode %q maps to %q, want %q", mode, got, want)
		}
	}
}
