//go:build linux

package surface

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// PR-G3.3 (blueprint part 2 C3): rpcd's HTTP /ubus bridge injects
// `ubus_rpc_session` into every call's arguments. The 5 P2 methods strip
// exactly that key (string value only) before the §2.2 whitelist checks and
// drop it; every other unknown key, other `ubus_*` keys included, is still
// E_INVALID_PARAM. Every case below goes through a real `__rpcd call`
// subprocess with the session on stdin, as rpcd delivers it.

// sessionCanary is a 32-hex value built at run time, so it can only appear
// in an output if the handler copied it there.
func sessionCanary(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// withSession returns params plus the rpcd-injected session field as JSON.
func withSession(t *testing.T, session any, params map[string]any) string {
	t.Helper()
	m := map[string]any{"ubus_rpc_session": session}
	for k, v := range params {
		m[k] = v
	}
	js, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(js)
}

// sessionBox is an rpcBox whose probe runner fails fast (single attempt).
func sessionBox(t *testing.T) *rpcBox {
	b := newRPCBox(t)
	b.env = append(b.env, "PROBE_ATTEMPTS=1", "PROBE_CURL_BIN="+filepath.Join(b.root, "absent"))
	return b
}

// startOK calls a task_start_* method, retrying only on E_BUSY (the previous
// runner may still hold task.lock between its final write and its exit).
func (b *rpcBox) startOK(method, stdin string) (map[string]any, string) {
	b.t.Helper()
	for i := 0; i < 250; i++ {
		m, raw, rc := b.call(method, stdin)
		if m["code"] == "E_BUSY" {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if rc != 0 || m["ok"] != true || m["state"] != "queued" || m["method"] != method {
			b.t.Fatalf("%s with session: want queued, got %s", method, raw)
		}
		return m, raw
	}
	b.t.Fatalf("%s: task slot never freed", method)
	return nil, ""
}

// assertNoCanary fails if the canary appears in s; it never prints the value.
func assertNoCanary(t *testing.T, where, s, canary string) {
	t.Helper()
	if strings.Contains(s, canary) {
		t.Fatalf("session canary leaked into %s", where)
	}
}

// runDirDump concatenates every regular file under the task run dir.
func runDirDump(t *testing.T, dir string) string {
	t.Helper()
	var sb strings.Builder
	filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			raw, _ := os.ReadFile(p)
			sb.Write(raw)
		}
		return nil
	})
	return sb.String()
}

// TestRPCSessionStartMethodsQueuedAndZeroTrace: all 4 task_start_* accept a
// string session, the task file never contains it (no params key at all for
// non-rollback, only snapshot for rollback), and the canary has zero hits in
// stdout, the task files and task_status (log_tail included). stderr is
// asserted empty by rpcBox.call on every call.
func TestRPCSessionStartMethodsQueuedAndZeroTrace(t *testing.T) {
	b := sessionBox(t)
	canary := sessionCanary(t)
	snap := "openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz"
	cases := []struct {
		method string
		params map[string]any
	}{
		{"task_start_probe", nil},
		{"task_start_sync", nil},
		{"task_start_apply", nil},
		{"task_start_rollback", nil},
		{"task_start_rollback", map[string]any{"snapshot": snap}},
	}
	for _, c := range cases {
		m, raw := b.startOK(c.method, withSession(t, canary, c.params))
		assertNoCanary(t, c.method+" stdout", raw, canary)
		id := m["task_id"].(string)
		fileRaw, err := os.ReadFile(filepath.Join(b.run, "tasks", id+".json"))
		if err != nil {
			t.Fatal(err)
		}
		assertNoCanary(t, c.method+" task file (queued)", string(fileRaw), canary)
		var rec map[string]any
		json.Unmarshal(fileRaw, &rec)
		params, _ := rec["params"].(map[string]any)
		if _, has := params["ubus_rpc_session"]; has {
			t.Fatalf("%s: session key persisted in task params", c.method)
		}
		if c.params == nil && len(params) != 0 {
			t.Fatalf("%s: unexpected task params %v", c.method, params)
		}
		if c.params != nil && (len(params) != 1 || params["snapshot"] != snap) {
			t.Fatalf("%s: task params must be exactly the snapshot, got %v", c.method, params)
		}
		st := b.waitFinal(id)
		view, _ := json.Marshal(st)
		tail, _ := json.Marshal(st["log_tail"])
		assertNoCanary(t, c.method+" task_status", string(view), canary)
		assertNoCanary(t, c.method+" log_tail", string(tail), canary)
		t.Logf("%s + session: queued %s -> %v, canary zero hits", c.method, id, st["state"])
	}
	assertNoCanary(t, "run dir files", runDirDump(t, b.run), canary)
}

// TestRPCSessionTaskStatus: with a string session task_status keeps its
// exact {task_id} contract: existing task -> status, unknown -> E_NOT_FOUND,
// session alone (task_id missing) -> E_INVALID_PARAM.
func TestRPCSessionTaskStatus(t *testing.T) {
	b := sessionBox(t)
	canary := sessionCanary(t)
	m, _ := b.startOK("task_start_rollback", "{}")
	id := m["task_id"].(string)
	b.waitFinal(id)
	st, raw, rc := b.call("task_status", withSession(t, canary, map[string]any{"task_id": id}))
	if rc != 0 || st["ok"] != true || st["task_id"] != id || st["method"] != "task_status" {
		t.Fatalf("task_status + session on existing task: %s", raw)
	}
	assertNoCanary(t, "task_status stdout", raw, canary)
	missing := withSession(t, canary, map[string]any{"task_id": "t-20261128T010203Z-aaaaaaaa"})
	nf, raw, _ := b.call("task_status", missing)
	if nf["ok"] != false || nf["code"] != "E_NOT_FOUND" {
		t.Fatalf("task_status + session on unknown id: want E_NOT_FOUND, got %s", raw)
	}
	assertNoCanary(t, "E_NOT_FOUND stdout", raw, canary)
	inv, raw, _ := b.call("task_status", withSession(t, canary, nil))
	if inv["code"] != "E_INVALID_PARAM" {
		t.Fatalf("session without task_id: want E_INVALID_PARAM, got %s", raw)
	}
	assertNoCanary(t, "E_INVALID_PARAM stdout", raw, canary)
	t.Logf("task_status + session: found / E_NOT_FOUND / E_INVALID_PARAM, canary zero hits")
}

// TestRPCSessionNonStringRejected: number, object, array, null and bool
// session values are E_INVALID_PARAM on all 5 methods and touch nothing.
func TestRPCSessionNonStringRejected(t *testing.T) {
	t.Parallel() // rejection-only: own t.TempDir box, no task runner, no timing, no t.Setenv
	b := sessionBox(t)
	bad := []string{`12345`, `{"s":"x"}`, `["x"]`, `null`, `true`}
	for _, method := range []string{"task_start_probe", "task_start_sync", "task_start_apply", "task_start_rollback", "task_status"} {
		for _, v := range bad {
			in := `{"ubus_rpc_session":` + v + `}`
			if method == "task_status" {
				in = `{"ubus_rpc_session":` + v + `,"task_id":"t-20261128T010203Z-aaaaaaaa"}`
			}
			b.wantErr(method, in, "E_INVALID_PARAM")
		}
	}
	b.wantErr("task_start_rollback", `{"ubus_rpc_session":1,"snapshot":"openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz"}`, "E_INVALID_PARAM")
	if _, err := os.Stat(b.run); !os.IsNotExist(err) {
		t.Fatal("rejected session values must not touch the run dir")
	}
}

// TestRPCSessionOtherKeysStillRejected: only the exact key is stripped.
// ubus_foo and other ubus_* keys, case variants and plain unknown keys stay
// E_INVALID_PARAM, with or without a valid session alongside; the error
// detail never echoes the session value; rollback still validates snapshot.
func TestRPCSessionOtherKeysStillRejected(t *testing.T) {
	t.Parallel() // rejection-only: own t.TempDir box, no task runner, no timing, no t.Setenv
	b := sessionBox(t)
	canary := sessionCanary(t)
	others := []string{"ubus_foo", "ubus_rpc_session_x", "ubus_rpc_sessio", "UBUS_RPC_SESSION", "ubus_", "x"}
	for _, method := range []string{"task_start_probe", "task_start_sync", "task_start_apply", "task_start_rollback", "task_status"} {
		for _, k := range others {
			p := map[string]any{k: canary}
			if method == "task_status" {
				p["task_id"] = "t-20261128T010203Z-aaaaaaaa"
			}
			b.wantErr(method, withSession(t, canary, p), "E_INVALID_PARAM")
			delete(p, "ubus_rpc_session")
			js, _ := json.Marshal(p)
			b.wantErr(method, string(js), "E_INVALID_PARAM")
		}
	}
	for _, method := range []string{"task_start_probe", "task_start_sync", "task_start_apply"} {
		b.wantErr(method, withSession(t, canary, map[string]any{"snapshot": "openclash-backup-1.tar.gz"}), "E_INVALID_PARAM")
	}
	for _, bad := range []string{"my.tar.gz", "../openclash-backup-1.tar.gz", "-openclash-backup-x.tar.gz", ".."} {
		in := withSession(t, canary, map[string]any{"snapshot": bad})
		m, raw, _ := b.call("task_start_rollback", in)
		if m["code"] != "E_INVALID_PARAM" {
			t.Fatalf("rollback + session + snapshot %q: %s", bad, raw)
		}
		assertNoCanary(t, "rollback E_INVALID_PARAM detail", raw, canary)
	}
	m, raw, _ := b.call("task_start_probe", withSession(t, canary, map[string]any{"ubus_foo": "y"}))
	if m["code"] != "E_INVALID_PARAM" {
		t.Fatalf("ubus_foo: %s", raw)
	}
	assertNoCanary(t, "E_INVALID_PARAM detail", raw, canary)
	if _, err := os.Stat(b.run); !os.IsNotExist(err) {
		t.Fatal("rejected parameters must not touch the run dir")
	}
}

// TestRPCSessionReadOnlyMethodsUnaffected: status / audit / snapshots never
// parse stdin, so the session passes through unchanged (no code change).
func TestRPCSessionReadOnlyMethodsUnaffected(t *testing.T) {
	b := sessionBox(t)
	canary := sessionCanary(t)
	for _, method := range []string{"status", "snapshots"} {
		m, raw, rc := b.call(method, withSession(t, canary, nil))
		if rc != 0 || (m["ok"] != true && m["code"] != "E_UNAVAILABLE") || m["method"] != method {
			t.Fatalf("%s + session: %s", method, raw)
		}
		assertNoCanary(t, method+" stdout", raw, canary)
		t.Logf("%s + session: ok, canary zero hits", method)
	}
}
