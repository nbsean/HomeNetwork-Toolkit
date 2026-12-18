//go:build linux

package surface

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// TestMain lets the test binary act as the homenet binary: `__rpcd` and
// `__task-run` argv go through the real Main, so task.Start spawns this
// same image exactly like production.
func TestMain(m *testing.M) {
	// PR-ENV-CHECK: sync refreshes the env cache; keep every test (and each
	// re-exec'd child, which inherits the variable) off /tmp/homenet.
	if os.Getenv("HOMENET_ENVCHECK_CACHE") == "" {
		dir, err := os.MkdirTemp("", "hn-envcheck-test-")
		if err != nil {
			panic(err)
		}
		os.Setenv("HOMENET_ENVCHECK_CACHE", filepath.Join(dir, "envcheck.json"))
	}
	if len(os.Args) > 1 && (os.Args[1] == "__rpcd" || os.Args[1] == "__task-run") {
		os.Exit(Main(os.Args))
	}
	// CLI tests re-exec this image as the homenet binary; the marker is read
	// only here, in test code (production Main never looks at it).
	if os.Getenv("SURFACE_TEST_AS_HOMENET") == "1" {
		os.Exit(Main(os.Args))
	}
	os.Exit(m.Run())
}

type rpcBox struct {
	t                     *testing.T
	root, run, bdir, snap string
	env                   []string
}

func newRPCBox(t *testing.T) *rpcBox {
	t.Helper()
	root := t.TempDir()
	b := &rpcBox{t: t, root: root, run: filepath.Join(root, "run"), bdir: filepath.Join(root, "backups")}
	os.MkdirAll(b.bdir, 0o700)
	b.env = append(os.Environ(),
		"HOMENET_RUN_DIR="+b.run, "HOMENET_BACKUP_DIR="+b.bdir, "BACKUP_DIR="+b.bdir,
		"HOMENET_OPENCLASH_DIR="+filepath.Join(root, "oc"), "OPENCLASH_DIR="+filepath.Join(root, "oc"),
		"NETWORK_INIT="+filepath.Join(root, "absent"), "OPENCLASH_INIT="+filepath.Join(root, "absent"))
	return b
}

func (b *rpcBox) call(method, stdin string) (map[string]any, string, int) {
	b.t.Helper()
	cmd := exec.Command(os.Args[0], "__rpcd", "call", method)
	cmd.Env, cmd.Stdin = b.env, strings.NewReader(stdin)
	var errb strings.Builder
	cmd.Stderr = &errb
	out, _ := cmd.Output()
	if errb.Len() != 0 {
		b.t.Fatalf("stderr must be empty: %q", errb.String())
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil || strings.Count(string(out), "\n") != 1 {
		b.t.Fatalf("%s: not one JSON line: %q", method, out)
	}
	return m, string(out), cmd.ProcessState.ExitCode()
}

func (b *rpcBox) wantErr(method, stdin, code string) {
	b.t.Helper()
	m, _, rc := b.call(method, stdin)
	if m["ok"] != false || m["code"] != code || rc != 0 {
		// Never echo parameter values or the raw response (session canaries,
		// snapshot names): only the method, the parameter key names and the
		// envelope's ok/error code.
		b.t.Fatalf("%s keys=%s: want %s exit 0, got ok=%v error=%v exit %d", method, paramKeys(stdin), code, m["ok"], errCode(m["code"]), rc)
	}
}

// paramKeys describes an rpcd stdin by its top-level JSON key names only.
func paramKeys(stdin string) string {
	if strings.TrimSpace(stdin) == "" {
		return "<empty>"
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdin), &obj); err != nil {
		return "<not a single JSON object>"
	}
	if obj == nil {
		return "<null>"
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return "[" + strings.Join(keys, ",") + "]"
}

// errCode prints the envelope error only when it is one of the frozen
// E_* codes (blueprint §2.2), never an arbitrary value.
func errCode(v any) string {
	s, ok := v.(string)
	if !ok {
		return "<none>"
	}
	switch s {
	case "E_USAGE", "E_UNAVAILABLE", "E_INVALID_PARAM", "E_NOT_FOUND", "E_BUSY", "E_PENDING_TX", "E_INTERNAL":
		return s
	}
	return "<other>"
}

func (b *rpcBox) status(id string) map[string]any {
	m, _, _ := b.call("task_status", `{"task_id":"`+id+`"}`)
	return m
}

func (b *rpcBox) waitFinal(id string) map[string]any {
	b.t.Helper()
	for i := 0; i < 500; i++ {
		m := b.status(id)
		if s := m["state"]; s != "queued" && s != "running" {
			return m
		}
		time.Sleep(20 * time.Millisecond)
	}
	b.t.Fatalf("task %s never finished", id)
	return nil
}

// TestListEightMethodsAndSignatures keeps its name for the tsv mapping; the
// list now has 13 methods: the original 8 plus the 5 v4 configuration
// methods (T-C V2-1).
func TestListEightMethodsAndSignatures(t *testing.T) {
	b := newRPCBox(t)
	out, err := exec.Command(os.Args[0], "__rpcd", "list").Output()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]map[string]any // T-C V2-1: values may be int / table
	if err := json.Unmarshal(out, &m); err != nil || len(m) != 38 {
		t.Fatalf("list: %s", out)
	}
	if m["task_start_rollback"]["snapshot"] != "string" || m["task_status"]["task_id"] != "string" || len(m["task_start_rollback"]) != 1 || len(m["task_status"]) != 1 {
		t.Fatalf("signatures: %s", out)
	}
	if len(m["task_start_probe"]) != 2 || m["task_start_probe"]["scope"] != "string" || m["task_start_probe"]["groups"] != "string" { // B4
		t.Fatalf("probe signature: %s", out)
	}
	if _, has := m["audit"]; has { // v2.0.0: the v3 audit RPC is removed
		t.Fatalf("audit still registered: %s", out)
	}
	for _, k := range []string{"status", "snapshots", "task_start_sync"} { // T-C V2-2: task_start_apply requires a generation_id (asserted below)
		if v, ok := m[k]; !ok || len(v) != 0 {
			t.Fatalf("%s signature: %s", k, out)
		}
	}
	// T-C V2-1: exact key sets and blobmsg types of the 5 v4 methods
	// ("string" -> string, number -> int32, {} -> table).
	isTable := func(v any) bool { x, ok := v.(map[string]any); return ok && len(x) == 0 }
	isInt := func(v any) bool { _, ok := v.(float64); return ok }
	isStr := func(v any) bool { return v == "string" }
	isArr := func(v any) bool { x, ok := v.([]any); return ok && len(x) == 0 } // T-C V2-4
	want := map[string]map[string]func(any) bool{
		"intent_get":       {},
		"secret_list":      {},
		"intent_set":       {"base_revision": isInt, "intent": isTable},
		"secret_set":       {"ref": isStr, "type": isStr, "value": isStr, "fields": isTable},
		"secret_delete":    {"ref": isStr},
		"secret_batch":     {"items": isArr, "rotate": isTable, "initial": isTable},
		"audit_v4":         {},                 // T-C V2-2
		"render_report":    {"task_id": isStr}, // T-C V2-2
		"task_start_adopt": {"confirm": isStr, "confirm_window": isStr},
		"task_start_apply": {"generation_id": isStr, "confirm_window": isStr}, // T-C V2-2

		"inbound_rotate":  {"ref": isStr, "protocol": isStr, "ss_cipher": isStr}, // T-C V2-3
		"access_grant":    {"pins": isTable, "label": isStr, "device": isStr, "peer": isStr, "revision": isStr, "lan": isArr},
		"access_manage":   {"request": isTable},
		"network_review":  {"query": isStr, "draft": isTable, "dns_probe": func(v any) bool { return v == true }},
		"dns_reconnect":   {"group": isStr, "confirm": func(v any) bool { return v == true }},
		"media_unpin":     {"group": isStr, "confirm": func(v any) bool { return v == true }},
		"inbound_network": {"listener_id": isStr},
		"inbound_export":  {"listener_id": isStr, "endpoint_override": isTable}, // T-C V2-3

		"nezha_status":          {},                                                 // T-C V2-4
		"task_start_nezha_pull": {},                                                 // T-C V2-4
		"nezha_import":          {"vps_id": isInt, "nodes": isArr, "source": isStr}, // T-C V2-4; v2.2.0: + source

		"task_start_acme_renew": {"vps_id": isInt, "host": isStr, "force": func(v any) bool { return v == true }, "deploy_pat": isStr}, // v1.3 B3b
	}
	for name, keys := range want {
		got, ok := m[name]
		if !ok || len(got) != len(keys) {
			t.Fatalf("%s signature: %s", name, out)
		}
		for k, check := range keys {
			if v, has := got[k]; !has || !check(v) {
				t.Fatalf("%s.%s signature: %s", name, k, out)
			}
		}
	}
	_ = b
}

func TestTaskStartParamValidation(t *testing.T) {
	t.Parallel() // rejection-only: own t.TempDir box, no task runner, no timing, no t.Setenv
	b := newRPCBox(t)
	for _, m := range []string{"task_start_probe", "task_start_sync", "task_start_apply"} {
		b.wantErr(m, `{"snapshot":"openclash-backup-1.tar.gz"}`, "E_INVALID_PARAM")
		b.wantErr(m, `{"x":1}`, "E_INVALID_PARAM")
		b.wantErr(m, `[1]`, "E_INVALID_PARAM")
		b.wantErr(m, `{} {}`, "E_INVALID_PARAM")
	}
	for _, bad := range []string{"my.tar.gz", "../openclash-backup-1.tar.gz", "-openclash-backup-x.tar.gz", "openclash-backup-a\nb.tar.gz", ".."} {
		js, _ := json.Marshal(map[string]string{"snapshot": bad})
		b.wantErr("task_start_rollback", string(js), "E_INVALID_PARAM")
	}
	b.wantErr("task_start_rollback", `{"snapshot":1}`, "E_INVALID_PARAM")
	b.wantErr("task_start_rollback", `{"other":"x"}`, "E_INVALID_PARAM")
	if _, err := os.Stat(b.run); !os.IsNotExist(err) {
		t.Fatal("rejected parameters must not touch the run dir")
	}
}

func TestTaskStatusValidationAndNotFound(t *testing.T) {
	t.Parallel() // rejection-only: own t.TempDir box, no task runner, no timing, no t.Setenv
	b := newRPCBox(t)
	for _, in := range []string{"", "{}", "null", `{"task_id":"x"}`, `{"task_id":"t-20261128T010203Z-ABCDEF12"}`, `{"task_id":"t-20261128T010203Z-aaaaaaaa","x":"y"}`} {
		b.wantErr("task_status", in, "E_INVALID_PARAM")
	}
	b.wantErr("task_status", `{"task_id":"t-20261128T010203Z-aaaaaaaa"}`, "E_NOT_FOUND")
	if _, err := os.Stat(b.run); !os.IsNotExist(err) {
		t.Fatal("task_status must not create anything")
	}
}

func TestAdoptRestoreRetryOnlyWithAdoptionPending(t *testing.T) {
	b := newRPCBox(t)
	p := filepath.Join(b.bdir, "pending")
	os.WriteFile(p, []byte("openclash-backup-test.tar.gz\n"), 0o600)
	b.wantErr("task_start_adopt_restore", "{}", "E_PENDING_TX")
	os.WriteFile(p, []byte("adopt-20260101T000000Z\n"), 0o600)
	b.wantErr("task_start_sync", "{}", "E_PENDING_TX")
	tx := filepath.Join(b.bdir, "tx-state.json")
	os.WriteFile(tx, []byte("{}\n"), 0o600)
	b.wantErr("task_start_adopt_restore", "{}", "E_PENDING_TX")
	os.Remove(tx)
	m, raw, _ := b.call("task_start_adopt_restore", "{}")
	if m["ok"] != true {
		t.Fatalf("adopt restore retry refused: %s", raw)
	}
	b.waitFinal(m["task_id"].(string))
}

func TestPendingTxBlocksNonRollback(t *testing.T) {
	b := newRPCBox(t)
	os.WriteFile(filepath.Join(b.bdir, "tx-state.json"), []byte("{}\n"), 0o600)
	for _, m := range []string{"task_start_probe", "task_start_sync", "task_start_apply"} {
		args := "{}"
		if m == "task_start_apply" {
			args = `{"generation_id":"g4-20000101T000000Z-00000000"}`
		}
		b.wantErr(m, args, "E_PENDING_TX")
	}
	os.Remove(filepath.Join(b.bdir, "tx-state.json"))
	os.WriteFile(filepath.Join(b.bdir, "pending"), []byte("x\n"), 0o600)
	b.wantErr("task_start_apply", `{"generation_id":"g4-20000101T000000Z-00000000"}`, "E_PENDING_TX")
	m, raw, _ := b.call("task_start_rollback", "")
	if m["ok"] != true {
		t.Fatalf("rollback must be allowed with pending: %s", raw)
	}
	b.waitFinal(m["task_id"].(string))
}

// TestRollbackTaskRoundTrip: queued response contract, then the runner
// (same image, __task-run) settles a final state readable by task_status.
func TestRollbackTaskRoundTrip(t *testing.T) {
	b := newRPCBox(t)
	m, raw, rc := b.call("task_start_rollback", `{"snapshot":"openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz"}`)
	if rc != 0 || m["ok"] != true || m["state"] != "queued" || m["action"] != "rollback" || m["method"] != "task_start_rollback" || m["schema_version"] != float64(1) {
		t.Fatalf("start: %s", raw)
	}
	for _, k := range []string{"task_id", "accepted_at"} {
		if s, _ := m[k].(string); s == "" {
			t.Fatalf("missing %s: %s", k, raw)
		}
	}
	st := b.waitFinal(m["task_id"].(string))
	if st["state"] != "failed" || st["stale"] != false || st["exit_code"] != float64(1) {
		t.Fatalf("missing snapshot must fail: %v", st)
	}
	tail, _ := json.Marshal(st["log_tail"])
	if !strings.Contains(string(tail), "显式指定的快照不存在") {
		t.Fatalf("log_tail: %s", tail)
	}
}

func TestBusyWhileTaskActive(t *testing.T) {
	b := newRPCBox(t)
	gen := b.stageForApply()
	os.MkdirAll(b.run, 0o700)
	holder, err := platform.TryLockFile(filepath.Join(b.run, "task.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	for _, action := range taskStartActions {
		m := action.method
		args := "{}"
		if m == "task_start_apply" {
			args = js(t, map[string]string{"generation_id": gen})
		}
		b.wantErr(m, args, "E_BUSY")
	}
	if ents, _ := os.ReadDir(filepath.Join(b.run, "tasks")); len(ents) != 0 {
		t.Fatal("BUSY must not write task files")
	}
	// B1 carry-over (c): a scoped probe refused with E_BUSY does not start
	// the scope's cooldown, so it is E_BUSY again (never E_RATE_LIMIT).
	cache := filepath.Join(b.root, "envcache", "env.json")
	b.env = append(b.env, "HOMENET_ENVCHECK_CACHE="+cache)
	for i := 0; i < 2; i++ {
		b.wantErr("task_start_probe", `{"scope":"active"}`, "E_BUSY")
	}
	if ents, _ := os.ReadDir(filepath.Dir(cache)); len(ents) != 0 {
		t.Fatal("E_BUSY consumed the probe cooldown")
	}
}

// B1 carry-over (d) through `__rpcd call`: with a v4 applied manifest an
// unknown group name is E_VALIDATION path groups (no task, no stamp); the
// JSON array form is accepted and queued with the comma form; a non-array
// non-string groups stays E_INVALID_PARAM.
func TestProbeGroupsValidatedAgainstGenerationRPC(t *testing.T) {
	b := newRPCBox(t)
	cache := filepath.Join(b.root, "envcache", "env.json")
	b.env = append(b.env, "HOMENET_ENVCHECK_CACHE="+cache)
	st := filepath.Join(b.root, "oc", "sec_providers", ".staging", "v4")
	os.MkdirAll(st, 0o700)
	man := `{"schema_version":1,"generation_id":"g4-20261128T010203Z-0123abcd","compiler_version":"x","created_at":"x",` +
		`"intent_sha256":"","secrets_sha256":"","config_sha256":"","stats":{"groups":{"Proxies":"a","🤖 AI专用":"b"},"proxies":0,"rules":{}},"findings":[]}`
	os.WriteFile(filepath.Join(st, "applied.json"), []byte(man+"\n"), 0o600)
	m, raw, _ := b.call("task_start_probe", `{"groups":["Proxies","Nope"]}`)
	errs, _ := m["errors"].([]any)
	if m["code"] != "E_VALIDATION" || len(errs) != 1 || errs[0].(map[string]any)["path"] != "groups" || strings.Contains(raw, "Nope") {
		t.Fatalf("unknown group: %v %v", m["code"], errs)
	}
	if m, _, _ := b.call("task_start_probe", `{"groups":"Proxies,Nope"}`); m["code"] != "E_VALIDATION" {
		t.Fatalf("unknown group (comma form): %v", m["code"])
	}
	if m, _, _ := b.call("task_start_probe", `{"groups":{"a":1}}`); m["code"] != "E_INVALID_PARAM" {
		t.Fatalf("object groups: %v", m["code"])
	}
	if _, err := os.Stat(filepath.Join(b.run, "tasks")); !os.IsNotExist(err) {
		t.Fatal("refused probe wrote a task")
	}
	if ents, _ := os.ReadDir(filepath.Dir(cache)); len(ents) != 0 {
		t.Fatal("refused probe consumed the cooldown")
	}
	ok, _ := b.startOK("task_start_probe", `{"groups":["Proxies","🤖 AI专用"]}`)
	rec, _ := os.ReadFile(filepath.Join(b.run, "tasks", ok["task_id"].(string)+".json"))
	if !strings.Contains(string(rec), `"groups":"Proxies,🤖 AI专用"`) {
		t.Fatalf("array not stored in the comma form: %s", rec)
	}
	b.waitFinal(ok["task_id"].(string))
}

func TestAdoptWindowArgument(t *testing.T) {
	for value, want := range map[string]string{"1": "", "true": "invalid_confirm_window", "0": "invalid_confirm_window"} {
		if got := checkStartParams("adopt", map[string]string{"confirm": "012345abcdef", "confirm_window": value}); got != want {
			t.Fatalf("confirm_window %q: %q", value, got)
		}
	}
}
