//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// v1.3 B3b: task_start_acme_renew through `__rpcd call`, the detached
// runner (fd 4 PAT pipe) and the vdPanel fake curl. No real ACME / DNS /
// panel endpoint is reached.

var (
	arPin   = strings.Repeat("ab", 32)
	arOther = strings.Repeat("cd", 32)
)

func arParams(extra map[string]any) map[string]any {
	m := map[string]any{"vps_id": 7, "deploy_pat": vdCanaryPAT}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
			continue
		}
		m[k] = v
	}
	return m
}

func arWSNode() map[string]any {
	return map[string]any{"name": "jp3", "region": "JP", "protocol": "vless-ws-tls", "server": "edge.example.net",
		"port": "443", "uuid": nzNodeUUID, "host": "edge.example.net", "path": "/edge-a1", "transport": "ws", "ca_sha256": arPin}
}

// arPanel is vdPanel uploading acme-renew.sh (its fs.write reply carries
// that script's size and hash) with the cached export of VPS 7 holding
// one vless-ws-tls node.
func arPanel(t *testing.T, b *cfgBox, stdout string) string {
	dir := vdPanel(t, b, goodDeployWhoami(), map[string]any{"exit_code": 0, "stdout": stdout, "stderr": "", "duration_ms": 1})
	script, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(nezha.AcmeScriptRel)))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(script)
	os.WriteFile(filepath.Join(dir, "reply-D-fs.write"), []byte(mcpReply(map[string]any{"size": len(script), "sha256": hex.EncodeToString(sum[:])})), 0o600)
	writeCachedExport(t, b.etc, 7, nzExport(t, 7, nzNode("jp1"), arWSNode()))
	return dir
}

func arStdout(chain string) string {
	return "homenet-acme: renew_result: renewed host=edge.example.net not_after=2027-03-01T00:00:00Z chain_sha256=" + chain + "\nhomenet-acme: done\n"
}

func TestAcmeRenewTaskEndToEnd(t *testing.T) {
	for _, c := range []struct {
		name, chain string
		imported    bool
		match       any
	}{
		{"no-pin", arPin, false, nil},
		{"pin-in-chain", arOther + "," + arPin, true, true},
		{"pin-not-in-chain", arOther, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := nzBox(t)
			dir := arPanel(t, b, arStdout(c.chain))
			if c.imported {
				b.ok("nezha_import", map[string]any{"vps_id": 7, "nodes": []any{"jp3"}})
			}
			intentBefore, _ := os.ReadFile(filepath.Join(b.etc, "intent.json"))
			m, raw := b.startOK("task_start_acme_renew", js(t, arParams(map[string]any{"host": "edge.example.net", "force": false})))
			noPAT(t, "queued reply", raw)
			if m["action"] != "vps_renew" {
				t.Fatalf("%v", m)
			}
			st := b.waitFinal(m["task_id"].(string))
			if st["state"] != "succeeded" || st["result_code"] != nezha.RenewOK || st["deadline_seconds"] != float64(300) {
				t.Fatalf("task %v %v %v", st["state"], st["result_code"], st["reason"])
			}
			res, _ := st["result"].(map[string]any)
			if res["renewed"] != true || res["not_after"] != "2027-03-01T00:00:00Z" || res["last_result"] != "renewed" ||
				res["fingerprint_match"] != c.match || res["fingerprint"] != strings.Split(c.chain, ",")[0][:16] || len(res) != 5 {
				t.Fatalf("result %v", res)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if string(calls) != "D-meta.whoami\nD-tools.list\nD-fs.write\nD-server.exec\n" {
				t.Fatalf("calls %q (no pull, no import)", calls)
			}
			// the fixed exec template itself is pinned by nezha's renew_test
			argv := readOr(filepath.Join(dir, "argv"))
			if after, _ := os.ReadFile(filepath.Join(b.etc, "intent.json")); string(after) != string(intentBefore) {
				t.Fatal("renew changed the router intent")
			}
			stJSON, _ := json.Marshal(st)
			noPAT(t, "task", string(stJSON)+runDirDump(t, b.run)+treeDump(t, b.etc)+argv)
		})
	}
}

// No confirm (non-destructive). Closed params, E_VALIDATION paths (host:
// pattern or not a vless-ws-tls host of the cached export), E_NOT_FOUND.
// Every refusal writes nothing and forks nothing.
func TestAcmeRenewRejections(t *testing.T) {
	t.Parallel() // rejection-only: own box, no runner
	b := nzBox(t)
	writeCachedExport(t, b.etc, 7, nzExport(t, 7, nzNode("jp1"), arWSNode()))
	fork := forkTrap(b)
	for _, e := range []map[string]any{{"x": 1}, {"confirm": "7"}, {"mode": "renew"}, {"vps_id": "7"}, {"force": "true"},
		{"host": 1}, {"deploy_pat": nil}, {"vps_id": nil}, {"ubus_rpc_session": 1}, {"protocol": "vless-ws-tls"}} {
		if m, _, _ := b.call("task_start_acme_renew", js(t, arParams(e))); m["error"] != "E_INVALID_PARAM" {
			t.Fatalf("keys %s: %v", paramKeys(js(t, arParams(e))), m["error"])
		}
	}
	for field, e := range map[string]map[string]any{
		"host": {"host": "Bad Host!"}, "deploy_pat": {"deploy_pat": "nzp_short"}, "vps_id": {"vps_id": 0},
	} {
		m, raw, _ := b.call("task_start_acme_renew", js(t, arParams(e)))
		errs, _ := m["errors"].([]any)
		if m["error"] != "E_VALIDATION" || len(errs) != 1 || errs[0].(map[string]any)["path"] != field || strings.Contains(raw, "Bad Host") {
			t.Fatalf("%s: %v %v", field, m["error"], errs)
		}
	}
	// a valid name that is not a vless-ws-tls host of VPS 7's export
	m, _, _ := b.call("task_start_acme_renew", js(t, arParams(map[string]any{"host": "other.example.net"})))
	if errs, _ := m["errors"].([]any); m["error"] != "E_VALIDATION" || len(errs) != 1 || errs[0].(map[string]any)["path"] != "host" {
		t.Fatalf("foreign host: %v", m)
	}
	if m, _, _ := b.call("task_start_acme_renew", js(t, arParams(map[string]any{"vps_id": 8}))); m["error"] != "E_NOT_FOUND" {
		t.Fatalf("unlisted vps: %v", m["error"])
	}
	if _, err := os.Stat(b.run); !os.IsNotExist(err) {
		t.Fatal("rejected renew touched the run dir")
	}
	if _, err := os.Stat(fork); err == nil {
		t.Fatal("rejected renew forked")
	}
}

// Lock isolation: the renew runner takes only vps-renew.lock. A held
// deploy or cleanup action lock does not block it; a held renew lock
// settles VPS_RENEW_FAILED / action_busy before any remote call. The
// outer task.lock is still shared by every task (one task at a time).
func TestAcmeRenewActionLockIsolation(t *testing.T) {
	b := nzBox(t)
	dir := arPanel(t, b, arStdout(arPin))
	os.MkdirAll(b.run, 0o700)
	for _, lock := range []string{"vps-deploy.lock", "vps-cleanup.lock"} {
		holder, err := platform.TryLockFile(filepath.Join(b.run, lock))
		if err != nil {
			t.Fatal(err)
		}
		m, _ := b.startOK("task_start_acme_renew", js(t, arParams(nil)))
		st := b.waitFinal(m["task_id"].(string))
		holder.Close()
		if st["state"] != "succeeded" || st["result_code"] != nezha.RenewOK {
			t.Fatalf("%s held: %v %v %v", lock, st["state"], st["result_code"], st["reason"])
		}
	}
	os.Remove(filepath.Join(dir, "calls"))
	holder, err := platform.TryLockFile(filepath.Join(b.run, "vps-renew.lock"))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := b.startOK("task_start_acme_renew", js(t, arParams(nil)))
	st := b.waitFinal(m["task_id"].(string))
	holder.Close()
	if st["state"] != "failed" || st["result_code"] != "VPS_RENEW_FAILED" || st["reason"] != reasonActionBusy || st["result"] != nil {
		t.Fatalf("renew lock held: %v %v %v", st["state"], st["result_code"], st["reason"])
	}
	if calls := readOr(filepath.Join(dir, "calls")); calls != "" {
		t.Fatalf("busy renew reached the panel: %q", calls)
	}
}
