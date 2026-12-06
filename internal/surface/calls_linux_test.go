//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The live call set (every method and parameter shape answered without
// starting a task) and the recorded task records the contract and envelope
// tests run through the real `__rpcd call` path.

func baseCalls() [][2]string {
	return [][2]string{
		{"status", ""}, {"snapshots", ""}, {"intent_get", ""}, {"secret_list", ""},
		{"audit_v4", ""}, {"nezha_status", ""}, {"render_report", `{"task_id":"t-20261128T010203Z-aaaaaaaa"}`},
		{"task_status", `{"task_id":"t-20261128T010203Z-aaaaaaaa"}`}, {"task_status", `{}`},
		{"task_start_probe", `{"x":1}`}, {"task_start_sync", `{"x":1}`}, {"task_start_nezha_pull", `{"x":1}`},
		{"task_start_apply", `{"generation_id":"bad"}`}, {"task_start_rollback", `{"snapshot":"../x"}`},
		{"intent_set", `{"base_revision":0}`}, {"intent_set", `{"base_revision":99,"intent":{}}`},
		{"secret_set", `{"ref":"x","type":"nope","value":"v"}`}, {"secret_delete", `{"ref":"absent"}`},
		{"inbound_rotate", `{"ref":"absent"}`}, {"inbound_export", `{"listener_id":"absent"}`},
		{"nezha_import", `{"vps_id":8,"nodes":[]}`}, {"nezha_import", `{"vps_id":7,"nodes":["jp9"]}`},
		{"task_start_vps_deploy", `{"vps_id":8,"protocol":"vless-reality","port":443,"sni":"www.example.com","dest":"www.example.com:443","node_name":"jp1","region":"JP","deploy_pat":"nzp_` + `CALLSET00000abcdefgh"}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"hysteria2","port":8443,"sni":"","dest":"x.com:443","node_name":"jp2","region":"JP","deploy_pat":"nzp_` + `CALLSET00000abcdefgh"}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"vless-reality","port":80,"sni":"www.example.com","dest":"www.example.com:443","node_name":"jp1","region":"JP","deploy_pat":"nzp_` + `CALLSET00000abcdefgh"}`},
		{"task_start_vps_deploy", `{"vps_id":7}`}, {"task_start_vps_deploy", `[]`},
		{"no_such_method", ""},
	}
}

const v2TaskID = "t-20261128T010203Z-"

// v2Records are task files in the exact v1.2.0 runner shape (final states
// only: never stale, so no /proc lookup).
var v2Records = map[string]string{
	"bbbbbbb1": `{"schema_version":1,"task_id":"%ID%","action":"sync","state":"succeeded","accepted_at":"2026-11-28T01:02:03Z","started_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:02:09Z","deadline_seconds":180,"exit_code":0,"result_code":"OK","generation_id":"g4-20261128T010209Z-0123abcd","log_tail":["[homenet] sync done"],"result":{"warn_codes":["relay_spof","sensitive_relaxed"]}}`,
	"bbbbbbb2": `{"schema_version":1,"task_id":"%ID%","action":"apply","state":"recovered","accepted_at":"2026-11-28T01:02:03Z","started_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:03:09Z","deadline_seconds":300,"exit_code":2,"result_code":"APPLY_FAILED_RESTORED","generation_id":"g4-20261128T010209Z-0123abcd","log_tail":[],"result":{"warn_codes":[],"attribution":{"egress_chain":["Proxies","✈️ S-a","HK 01"],"providers":[{"name":"sub_a","nodes":0,"status":"empty"},{"name":"sub_b","nodes":2,"status":"ok"}],"restored_snapshot":"openclash-20261128T010203Z.tar.gz"}}}`,
	"bbbbbbb3": `{"schema_version":1,"task_id":"%ID%","action":"vps_cleanup","state":"succeeded","accepted_at":"2026-11-28T01:02:03Z","started_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:02:30Z","deadline_seconds":300,"params":{"vps_id":"7","mode":"remove","protocol":"hysteria2"},"exit_code":0,"result_code":"VPS_CLEANUP_OK","log_tail":[],"result":{"export_deleted":false,"export_nodes_left":1,"mode":"remove","protocol":"hysteria2","removed":["hysteria2"],"router_nodes_left":1,"hint":"delete_router_nodes_in_luci"}}`,
	"bbbbbbb4": `{"schema_version":1,"task_id":"%ID%","action":"vps_cleanup","state":"succeeded","accepted_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:02:30Z","deadline_seconds":300,"exit_code":0,"result_code":"VPS_CLEANUP_OK","log_tail":[],"result":{"export_deleted":true,"export_nodes_left":0,"mode":"uninstall","protocol":null,"removed":["hysteria2","shared"],"router_nodes_left":0}}`,
	"bbbbbbb5": `{"schema_version":1,"task_id":"%ID%","action":"vps_deploy","state":"failed","accepted_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:04:30Z","deadline_seconds":300,"exit_code":1,"result_code":"VPS_DEPLOY_FAILED","reason":"deploy_budget","log_tail":[],"result":{"sni_changed":true}}`,
	"bbbbbbb6": `{"schema_version":1,"task_id":"%ID%","action":"probe","state":"succeeded","accepted_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:02:13Z","deadline_seconds":60,"params":{"scope":"active"},"exit_code":0,"result_code":"PROBE_OK","log_tail":[]}`,
}

// callSet is baseCalls plus every method and parameter shape
// that is answered without starting a task.
func callSet() [][2]string {
	pat := `"deploy_pat":"nzp_` + `CALLSET00000abcdefgh"`
	vr := `"protocol":"vless-reality","port":443,"sni":"www.example.com","dest":"www.example.com:443",`
	out := baseCalls()
	out = append(out, [][2]string{
		{"task_start_probe", `{"scope":"bogus"}`}, {"task_start_probe", `{"scope":"all","groups":"Proxies"}`},
		{"task_start_probe", `{"groups":"a,b,c,d,e"}`}, {"task_start_probe", `{"groups":""}`},
		{"task_start_probe", `{"groups":"a/b"}`}, {"task_start_probe", `{"scope":"active","x":"1"}`},
		{"task_start_apply", `{"generation_id":"g4-20261128T010203Z-aaaaaaaa"}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"remove","protocol":"hysteria2","confirm":"07",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"purge","confirm":"7",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"uninstall","protocol":"hysteria2","confirm":"7",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"remove","confirm":"7",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"remove","protocol":"anytls","confirm":"7",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":8,"mode":"uninstall","confirm":"8",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"uninstall","confirm":"7","sni":"",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"uninstall","confirm":"7","deploy_pat":"nzp_short"}`},
		{"task_start_vps_cleanup", `{}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"hysteria2","port":8443,"sni":"Bad.Example.com","dest":"","node_name":"jp2","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"hysteria2","port":8443,"sni":"cdn.example.com","dest":"x.com:443","node_name":"jp2","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"hysteria2","port":8443,"sni":"cert.example.com","dest":"","node_name":"jp2","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"hysteria2","port":80,"sni":"","dest":"","node_name":"jp2","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,` + vr + `"node_name":"jp 1","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,` + vr + `"node_name":"jp1","region":"XX",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"vless-reality","port":443,"sni":"www.example.com","dest":"www.example.com","node_name":"jp1","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"vless-ws-tls","port":443,"sni":"www.example.com","dest":"www.example.com:443","node_name":"jp1","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,` + vr + `"node_name":"jp1","region":"JP","auto_import":"yes",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,` + vr + `"node_name":"jp1","region":"JP","mode":"remove",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":0,` + vr + `"node_name":"jp1","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,` + vr + `"node_name":"jp1","region":"JP","deploy_pat":"nzp_short"}`},
	}...)
	for _, id := range []string{"bbbbbbb1", "bbbbbbb2", "bbbbbbb3", "bbbbbbb4", "bbbbbbb5", "bbbbbbb6"} {
		out = append(out, [2]string{"task_status", `{"task_id":"` + v2TaskID + id + `"}`})
	}
	return out
}

func writeTaskRecords(t *testing.T, run string) {
	t.Helper()
	dir := filepath.Join(run, "tasks")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chmod(run, 0o700)
	for id, rec := range v2Records {
		full := v2TaskID + id
		body := strings.Replace(rec, "%ID%", full, 1) + "\n"
		if err := os.WriteFile(filepath.Join(dir, full+".json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func exec0list(t *testing.T, b *cfgBox) (string, error) {
	cmd := exec.Command(os.Args[0], "__rpcd", "list")
	cmd.Env = b.env
	o, err := cmd.Output()
	return string(o), err
}
