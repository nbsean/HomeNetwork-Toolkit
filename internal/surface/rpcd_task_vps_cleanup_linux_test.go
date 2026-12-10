//go:build linux

package surface

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
)

// B4: task_start_vps_cleanup through `__rpcd call`, the detached runner
// with the fd 4 PAT pipe and the fake curl of vdPanel.

func vcParams(extra map[string]any) map[string]any {
	m := map[string]any{"vps_id": 7, "mode": "remove", "protocol": "hysteria2", "confirm": "7", "deploy_pat": vdCanaryPAT}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
			continue
		}
		m[k] = v
	}
	return m
}

// v3.0.0: a cleanup request may only carry remove/uninstall. renew (and any
// other valid mode) must be rejected at the parse boundary, not dispatched as
// another task action.
func TestCleanupRPCRejectsNonCleanupModes(t *testing.T) {
	pat := "nzp_" + "AAAAAAAAAAAAAAAA"
	for _, mode := range []string{"", "renew", "discover", "nodes", "bogus"} {
		raw := map[string]any{"vps_id": 7, "mode": mode, "confirm": "7", "deploy_pat": pat}
		req, gotPat, field, ok := parseVPSTask(vpsCleanupMethod, []byte(js(t, raw)))
		if !ok || field != "mode" || gotPat != nil {
			t.Fatalf("mode %q: ok=%v field=%q pat=%v (%v)", mode, ok, field, gotPat != nil, req)
		}
	}
	raw := map[string]any{"vps_id": 7, "mode": "remove", "protocol": "hysteria2", "confirm": "7", "deploy_pat": pat}
	req, gotPat, field, ok := parseVPSTask(vpsCleanupMethod, []byte(js(t, raw)))
	if !ok || field != "" || gotPat == nil || req.Mode != "remove" {
		t.Fatalf("valid cleanup rejected: ok=%v field=%q", ok, field)
	}
}

func TestVPSCleanupTaskEndToEnd(t *testing.T) {
	b := nzBox(t)
	exec := map[string]any{"exit_code": 0, "stdout": "homenet-deploy: export written\nhomenet-deploy: done\n", "stderr": "", "duration_ms": 1}
	dir := vdPanel(t, b, goodDeployWhoami(), exec)
	intentBefore, _ := os.ReadFile(filepath.Join(b.etc, "intent.json"))
	backups := treeDump(t, b.bdir)
	m, raw := b.startOK("task_start_vps_cleanup", js(t, vcParams(map[string]any{"ubus_rpc_session": "0123456789abcdef"})))
	noPAT(t, "queued reply", raw)
	if m["action"] != "vps_cleanup" {
		t.Fatalf("%v", m)
	}
	st := b.waitFinal(m["task_id"].(string))
	if st["state"] != "succeeded" || st["result_code"] != nezha.CleanupOK || st["deadline_seconds"] != float64(300) {
		t.Fatalf("task %v %v %v", st["state"], st["result_code"], st["reason"])
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if string(calls) != "D-meta.whoami\nD-tools.list\nD-fs.write\nD-server.exec\n" {
		t.Fatalf("calls %q (no pull, no import)", calls)
	}
	res, _ := json.Marshal(st["result"])
	if string(res) != `{"export_deleted":false,"export_nodes_left":1,"mode":"remove","protocol":"hysteria2","removed":["hysteria2"],"router_nodes_left":0}` {
		t.Fatalf("result %s", res)
	}
	intentAfter, _ := os.ReadFile(filepath.Join(b.etc, "intent.json"))
	if string(intentAfter) != string(intentBefore) || treeDump(t, b.bdir) != backups {
		t.Fatal("cleanup changed the router intent or transaction directory")
	}
	stJSON, _ := json.Marshal(st)
	noPAT(t, "task", string(stJSON)+runDirDump(t, b.run)+treeDump(t, b.etc)+readOr(filepath.Join(dir, "argv"))+readOr(filepath.Join(dir, "environ"))+readOr(filepath.Join(dir, "cmdline")))
}

// Lead ruling: confirm == strconv.Itoa(vps_id); missing / padded /
// different -> E_CONFIRM. Closed params, E_VALIDATION paths, E_NOT_FOUND.
// Every refusal writes nothing, forks nothing and echoes no value.
func TestVPSCleanupRejections(t *testing.T) {
	t.Parallel() // rejection-only: own box, no runner
	b := nzBox(t)
	fork := forkTrap(b)
	for _, e := range []map[string]any{{"confirm": nil}, {"confirm": " 7"}, {"confirm": "07"}, {"confirm": "7 "}, {"confirm": "8"}, {"confirm": "+7"}, {"confirm": ""}} {
		m, raw, _ := b.call("task_start_vps_cleanup", js(t, vcParams(e)))
		if m["ok"] != false || m["code"] != "E_CONFIRM" {
			t.Fatalf("confirm %v: %v", e["confirm"], m["code"])
		}
		noPAT(t, "confirm reply", raw)
	}
	for _, e := range []map[string]any{{"x": 1}, {"confirm": 7}, {"vps_id": "7"}, {"mode": nil}, {"deploy_pat": nil}, {"ubus_rpc_session": 1}, {"sni": ""}} {
		if m, _, _ := b.call("task_start_vps_cleanup", js(t, vcParams(e))); m["code"] != "E_INVALID_PARAM" {
			t.Fatalf("keys %s: %v", paramKeys(js(t, vcParams(e))), m["code"])
		}
	}
	for field, e := range map[string]map[string]any{
		"mode": {"mode": "purge"}, "protocol": {"protocol": "anytls"}, "deploy_pat": {"deploy_pat": "nzp_short"},
	} {
		m, raw, _ := b.call("task_start_vps_cleanup", js(t, vcParams(e)))
		errs, _ := m["errors"].([]any)
		if m["code"] != "E_VALIDATION" || len(errs) != 1 || errs[0].(map[string]any)["path"] != field || strings.Contains(raw, "purge") {
			t.Fatalf("%s: %v %v", field, m["code"], errs)
		}
	}
	for _, e := range []map[string]any{{"protocol": nil}, {"mode": "uninstall"}} { // remove w/o protocol; uninstall with one
		m, _, _ := b.call("task_start_vps_cleanup", js(t, vcParams(e)))
		errs, _ := m["errors"].([]any)
		if m["code"] != "E_VALIDATION" || len(errs) != 1 || errs[0].(map[string]any)["path"] != "protocol" {
			t.Fatalf("%v: %v", e, m["code"])
		}
	}
	if m, _, _ := b.call("task_start_vps_cleanup", js(t, vcParams(map[string]any{"vps_id": 8, "confirm": "8"}))); m["code"] != "E_NOT_FOUND" {
		t.Fatalf("unlisted vps: %v", m["code"])
	}
	if _, err := os.Stat(b.run); !os.IsNotExist(err) {
		t.Fatal("rejected cleanup touched the run dir")
	}
	if _, err := os.Stat(fork); err == nil {
		t.Fatal("rejected cleanup forked")
	}
}
