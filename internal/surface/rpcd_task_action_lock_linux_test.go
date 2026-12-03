//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// B1 item 4: per-action locks. deploy, cleanup and renew own distinct
// lock files; the task slot lock alone still decides E_BUSY of the
// task_start_* methods (unchanged). A runner whose action lock is held
// settles <ACTION>_FAILED / action_busy without any remote call; the
// foreground CLI deploy answers E_BUSY before any remote call.

func TestActionLockNamesDistinct(t *testing.T) {
	seen := map[string]bool{"task.lock": true}
	for _, a := range []string{"vps_deploy", "vps_cleanup", "vps_renew"} {
		n := actionLockNames[a]
		if n == "" || seen[n] {
			t.Fatalf("%s lock %q missing or shared", a, n)
		}
		seen[n] = true
	}
	t.Setenv("HOMENET_RUN_DIR", filepath.Join(t.TempDir(), "run"))
	d, err := lockAction("vps_deploy")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockAction("vps_deploy"); err != errActionBusy {
		t.Fatalf("second deploy lock: %v", err)
	}
	c, err := lockAction("vps_cleanup") // a different action is not blocked
	if err != nil {
		t.Fatalf("cleanup blocked by deploy: %v", err)
	}
	c.Close()
	d.Close()
	if f, err := lockAction("vps_deploy"); err != nil {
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
		{"task_start_vps_deploy", "vps-deploy.lock", js(t, vdParams(nil)), "VPS_DEPLOY_FAILED"},
		{"task_start_vps_cleanup", "vps-cleanup.lock", js(t, vcParams(nil)), "VPS_CLEANUP_FAILED"},
		// B2 (B1 review P2 1): a cleanup task also needs the deploy lock, so
		// it never runs beside a foreground CLI deploy of the same VPS
		{"task_start_vps_cleanup", "vps-deploy.lock", js(t, vcParams(nil)), "VPS_CLEANUP_FAILED"},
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

func TestCLIVPSDeployActionLockHeldIsBusy(t *testing.T) {
	b := nzBox(t)
	mark := forkTrap(b)
	os.MkdirAll(b.run, 0o700)
	holder, err := platform.TryLockFile(filepath.Join(b.run, "vps-deploy.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	cmd := exec.Command(os.Args[0], "vps", "deploy", "--vps-id", "7", "--port", "443", "--sni", "www.example.com",
		"--dest", "www.example.com:443", "--node-name", "jp1", "--region", "JP")
	cmd.Env = append(append([]string{}, b.env...), "SURFACE_TEST_AS_HOMENET=1")
	cmd.Stdin = strings.NewReader(vdCanaryPAT + "\n")
	var o, e strings.Builder
	cmd.Stdout, cmd.Stderr = &o, &e
	_ = cmd.Run()
	var m map[string]any
	if err := json.Unmarshal([]byte(o.String()), &m); err != nil || cmd.ProcessState.ExitCode() != 1 || m["code"] != "E_BUSY" {
		t.Fatalf("cli busy: rc=%d code=%v", cmd.ProcessState.ExitCode(), m["code"])
	}
	noPAT(t, "cli busy", o.String()+e.String())
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("busy deploy forked")
	}
}
