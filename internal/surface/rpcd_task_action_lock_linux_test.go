//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// B1 item 4: per-action locks. renew, discover and nodes own distinct lock
// files; the task slot lock alone still decides E_BUSY of the task_start_*
// methods (unchanged). A runner whose action lock is held settles
// <ACTION>_FAILED / action_busy without any remote call.

func TestActionLockNamesDistinct(t *testing.T) {
	seen := map[string]bool{"task.lock": true}
	for _, a := range []string{"vps_renew", "vps_discover", "vps_nodes"} {
		n := actionLockNames[a]
		if n == "" || seen[n] {
			t.Fatalf("%s lock %q missing or shared", a, n)
		}
		seen[n] = true
	}
	t.Setenv("HOMENET_RUN_DIR", filepath.Join(t.TempDir(), "run"))
	d, err := lockAction("vps_renew")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockAction("vps_renew"); err != errActionBusy {
		t.Fatalf("second renew lock: %v", err)
	}
	c, err := lockAction("vps_nodes") // a different action is not blocked
	if err != nil {
		t.Fatalf("nodes blocked by renew: %v", err)
	}
	c.Close()
	d.Close()
	if f, err := lockAction("vps_renew"); err != nil {
		t.Fatalf("released lock: %v", err)
	} else {
		f.Close()
	}
	if _, err := lockAction("probe"); err == nil {
		t.Fatal("probe has no action lock")
	}
}

func TestVPSTaskActionLockHeldSettlesActionBusy(t *testing.T) {
	b := nzBox(t)
	dir := vdPanel(t, b, goodDeployWhoami(), goodExec())
	os.MkdirAll(b.run, 0o700)
	for _, c := range []struct{ method, lock, params, code string }{
		{"task_start_vps_nodes", "vps-nodes.lock", js(t, map[string]any{"vps_id": 7, "action": "list", "options": map[string]any{}, "deploy_pat": "nzp_" + "LOCKCANARY0000abcdef"}), "VPS_NODES_FAILED"},
	} {
		holder, err := platform.TryLockFile(filepath.Join(b.run, c.lock))
		if err != nil {
			t.Fatal(err)
		}
		m, _ := b.startOK(c.method, c.params) // task.lock is free: accepted as before
		st := b.waitFinal(m["task_id"].(string))
		holder.Close()
		if st["state"] != "failed" || st["result_code"] != c.code || st["reason"] != reasonActionBusy || st["result"] != nil {
			t.Fatalf("%s: %v %v %v", c.method, st["state"], st["result_code"], st["reason"])
		}
	}
	if calls := readOr(filepath.Join(dir, "calls")); calls != "" {
		t.Fatalf("busy action reached the panel: %q", calls)
	}
}
