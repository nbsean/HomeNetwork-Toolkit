//go:build linux

package surface

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
)

// T-C V2-5: task_start_vps_deploy through the real `__rpcd call` path, the
// detached `__task-run <id> --pat-fd=4` runner and a fake curl on PATH.
// The deploy PAT canary is assembled at run time; it must have zero hits
// in every file, argv, environment and reply (V25 negative #1).

var (
	vdCanaryBody = "DEPLOYCANARY" + "0007abcdefghij"
	vdCanaryPAT  = "nzp_" + vdCanaryBody
)

func vdParams(extra map[string]any) map[string]any {
	m := map[string]any{"vps_id": 7, "protocol": "vless-reality", "port": 443, "sni": "www.example.com",
		"dest": "www.example.com:443", "node_name": "jp1", "region": "JP", "deploy_pat": vdCanaryPAT}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
			continue
		}
		m[k] = v
	}
	return m
}

func repoScript(t *testing.T) []byte {
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(nezha.ScriptRel)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// vdPanel installs a curl stub for both tokens. It classifies each call
// (D = deploy token, R = read-only token) without writing any token, and
// at the first deploy call records the runner's fd 3 / fd 4 targets,
// cmdline and environment (the runner is the stub's parent).
func vdPanel(t *testing.T, b *cfgBox, whoami map[string]any, exec map[string]any) string {
	dir := filepath.Join(b.root, "panel")
	os.MkdirAll(dir, 0o700)
	script := repoScript(t)
	sum := sha256.Sum256(script)
	exp := nzExport(t, 7, nzNode("jp1"))
	esum := sha256.Sum256(exp)
	roWho := map[string]any{"user_id": 1, "is_admin": false, "token_id": 1, "scopes": []string{"nezha:server:read", "nezha:inventory:read"}, "server_ids": []int{7}}
	replies := map[string]string{
		"D-meta.whoami": mcpReply(whoami),
		"R-meta.whoami": mcpReply(roWho),
		"D-tools.list":  `{"jsonrpc":"2.0","id":__ID__,"result":{"tools":[{"name":"meta.whoami"},{"name":"fs.write"},{"name":"server.exec"},{"name":"fs.read"}]}}`,
		"D-fs.write":    mcpReply(map[string]any{"size": len(script), "sha256": hex.EncodeToString(sum[:])}),
		"D-server.exec": mcpReply(exec),
		"R-server.list": mcpReply(map[string]any{"servers": []any{map[string]any{"id": 7, "name": "a", "online": true}}, "count": 1}),
		"R-fs.read":     mcpReply(map[string]any{"content": string(exp), "encoding": "utf8", "size": len(exp), "sha256": hex.EncodeToString(esum[:])}),
	}
	for k, v := range replies {
		os.WriteFile(filepath.Join(dir, "reply-"+k), []byte(v), 0o600)
	}
	stub := "#!/bin/sh\nD='" + dir + "'\n" +
		"printf '%s\\n' \"$@\" >> \"$D/argv\"\nenv >> \"$D/env\"\ncfg=$(cat)\n" +
		"case \"$cfg\" in *" + "DEPLOYCANARY" + "*) who=D ;; *) who=R ;; esac\n" +
		"tool=$(printf '%s' \"$cfg\" | sed -n 's/.*\\\\\"name\\\\\":\\\\\"\\([a-z.]*\\)\\\\\".*/\\1/p' | head -n1)\n" +
		"case \"$cfg\" in *'\\\"method\\\":\\\"tools/list\\\"'*) tool=tools.list ;; esac\n" +
		"id=$(printf '%s' \"$cfg\" | sed -n 's/.*\\\\\"id\\\\\":\\([0-9]*\\).*/\\1/p' | head -n1)\n" +
		"echo \"$who-$tool\" >> \"$D/calls\"\n" +
		"if [ \"$who\" = D ] && [ ! -f \"$D/fd3\" ]; then\n" +
		"  readlink /proc/$PPID/fd/3 > \"$D/fd3\"; for f in /proc/$PPID/fd/*; do readlink \"$f\"; done > \"$D/runnerfds\"\n" +
		"  tr '\\0' ' ' < /proc/$PPID/cmdline > \"$D/cmdline\"; tr '\\0' '\\n' < /proc/$PPID/environ > \"$D/environ\"\n" +
		"  ls /proc/$$/fd > \"$D/selffd\"\nfi\n" +
		"[ -f \"$D/reply-$who-$tool\" ] || exit 7\n" +
		"sed \"s/__ID__/$id/\" \"$D/reply-$who-$tool\"\nprintf '\\n200\\napplication/json'\n"
	os.WriteFile(filepath.Join(dir, "curl"), []byte(stub), 0o755)
	share, _ := filepath.Abs(filepath.Join("..", ".."))
	b.env = append(b.env, "PATH="+dir+":"+os.Getenv("PATH"), "HOMENET_SHARE_DIR="+share)
	return dir
}

func goodDeployWhoami() map[string]any {
	return map[string]any{"user_id": 1, "is_admin": false, "token_id": 9, "scopes": []string{"nezha:server:exec", "nezha:server:write"}, "server_ids": []int{7}}
}

func goodExec() map[string]any {
	return map[string]any{"exit_code": 0, "stdout": "homenet-deploy: export written\nhomenet-deploy: done\n", "stderr": "", "duration_ms": 10}
}

func noPAT(t *testing.T, where, s string) {
	t.Helper()
	if strings.Contains(s, vdCanaryBody) {
		t.Fatalf("deploy PAT canary found in %s", where)
	}
}

func TestVPSDeployTaskEndToEndZeroPATTrace(t *testing.T) {
	b := nzBox(t)
	dir := vdPanel(t, b, goodDeployWhoami(), goodExec())
	backups := treeDump(t, b.bdir)
	intentBefore, _ := os.ReadFile(filepath.Join(b.etc, "intent.json"))
	m, raw := b.startOK("task_start_vps_deploy", js(t, vdParams(map[string]any{"ubus_rpc_session": "0123456789abcdef"})))
	noPAT(t, "queued reply", raw)
	st := b.waitFinal(m["task_id"].(string))
	if st["state"] != "succeeded" || st["result_code"] != nezha.DeployOK || st["deadline_seconds"] != float64(300) {
		t.Fatalf("task %v %v %v", st["state"], st["result_code"], st["reason"])
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	want := "D-meta.whoami\nD-tools.list\nD-fs.write\nD-server.exec\nR-meta.whoami\nR-server.list\nR-fs.read\nR-fs.read\n" // v2.3.0: + status read
	if string(calls) != want {
		t.Fatalf("calls %q", calls)
	}
	// R2: fd 3 is task.lock in the runner, the runner argv carries only
	// --pat-fd=4, and curl inherits neither fd 3 nor fd 4 (the pipe itself
	// is closed right after the read: task.TestSecretPipeFD4).
	fd3, _ := os.ReadFile(filepath.Join(dir, "fd3"))
	cmdline, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
	selffd, _ := os.ReadFile(filepath.Join(dir, "selffd"))
	if strings.TrimSpace(string(fd3)) != filepath.Join(b.run, "task.lock") {
		t.Fatalf("runner fd 3 = %q, want task.lock", fd3)
	}
	if !strings.Contains(string(cmdline), "__task-run t-") || !strings.HasSuffix(strings.TrimSpace(string(cmdline)), "--pat-fd=4") {
		t.Fatalf("runner cmdline %q", cmdline)
	}
	for _, fd := range strings.Fields(string(selffd)) {
		if fd == "3" || fd == "4" {
			t.Fatalf("curl inherited fd %s", fd)
		}
	}
	// V25 #1: zero hits everywhere.
	stJSON, _ := json.Marshal(st)
	for where, s := range map[string]string{"task status": string(stJSON), "run dir": runDirDump(t, b.run), "etc": treeDump(t, b.etc),
		"curl argv": readOr(filepath.Join(dir, "argv")), "curl env": readOr(filepath.Join(dir, "env")),
		"runner cmdline": string(cmdline), "runner environ": readOr(filepath.Join(dir, "environ"))} {
		noPAT(t, where, s)
		if strings.Contains(s, "Bearer") && where != "etc" {
			t.Fatalf("%s carries a bearer header", where)
		}
	}
	// V25 #9: no transaction state, no import, no apply.
	intentAfter, _ := os.ReadFile(filepath.Join(b.etc, "intent.json"))
	if treeDump(t, b.bdir) != backups || string(intentAfter) != string(intentBefore) {
		t.Fatal("deploy touched the transaction directory or the intent")
	}
	if _, err := os.Stat(filepath.Join(b.root, "oc")); !os.IsNotExist(err) {
		t.Fatal("deploy touched the live OpenClash directory")
	}
	s := b.ok("nezha_status", map[string]any{})
	if v := s["vps"].([]any)[0].(map[string]any); v["export_available"] != true {
		t.Fatalf("export not cached: %v", v)
	}
}

// Design decision Q1: the fake curl records each call's argv; fs.write and
// every read call use --max-time 15, only server.exec uses 170, and the
// rest of the argv equals the read side token for token.
func TestVPSDeployCurlArgvOnlyExecLong(t *testing.T) {
	b := nzBox(t)
	dir := vdPanel(t, b, goodDeployWhoami(), goodExec())
	m, _ := b.startOK("task_start_vps_deploy", js(t, vdParams(nil)))
	if st := b.waitFinal(m["task_id"].(string)); st["result_code"] != nezha.DeployOK {
		t.Fatalf("task %v %v", st["result_code"], st["reason"])
	}
	calls := strings.Fields(readOr(filepath.Join(dir, "calls")))
	argv := strings.Split(strings.TrimRight(readOr(filepath.Join(dir, "argv")), "\n"), "\n")
	read := "--proto =https --proto-redir =https --max-redirs 0 --connect-timeout 5 --max-time 15 --max-filesize 1048576 -K -"
	const n = 14
	if len(calls) != 8 || len(argv) != n*len(calls) { // v2.3.0: + status read
		t.Fatalf("calls %v argv lines %d", calls, len(argv))
	}
	for i, c := range calls {
		want := read
		if c == "D-server.exec" {
			want = strings.Replace(read, "--max-time 15", "--max-time 170", 1)
		}
		if got := strings.Join(argv[i*n:(i+1)*n], " "); got != want {
			t.Fatalf("%s argv %q", c, got)
		}
	}
}

func readOr(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func TestVPSDeployAutoImportWritesSecretsThenIntentOnly(t *testing.T) {
	b := nzBox(t)
	vdPanel(t, b, goodDeployWhoami(), goodExec())
	backups := treeDump(t, b.bdir)
	m, _ := b.startOK("task_start_vps_deploy", js(t, vdParams(map[string]any{"auto_import": true})))
	st := b.waitFinal(m["task_id"].(string))
	if st["state"] != "succeeded" || st["result_code"] != nezha.DeployImported {
		t.Fatalf("task %v %v %v", st["state"], st["result_code"], st["reason"])
	}
	id := nezha.NodeID(7, "jp1")
	sec, _ := os.ReadFile(filepath.Join(b.etc, "secrets.yaml"))
	doc, _ := os.ReadFile(filepath.Join(b.etc, "intent.json"))
	if !strings.Contains(string(sec), id+":") || !strings.Contains(string(doc), `"node_ref": "`+id+`"`) {
		t.Fatal("auto_import did not write both files")
	}
	noPAT(t, "secrets.yaml", string(sec))
	if treeDump(t, b.bdir) != backups {
		t.Fatal("auto_import touched the transaction directory")
	}
	if _, err := os.Stat(filepath.Join(b.root, "oc")); !os.IsNotExist(err) {
		t.Fatal("auto_import applied")
	}
}

// V25 #6 + R4: read-only scope or a token not limited to exactly the
// target fails in stage 1 with zero fs.write / server.exec calls.
func TestVPSDeployInsufficientOrUnboundedPATFailsBeforeVPS(t *testing.T) {
	for reason, who := range map[string]map[string]any{
		"pat_scope_insufficient":     {"scopes": []string{"nezha:server:read"}, "server_ids": []int{7}},
		"pat_scope_unbounded":        {"scopes": []string{"nezha:server:exec", "nezha:server:write"}, "server_ids": []int{}},
		"pat_scope_multiple_servers": {"scopes": []string{"nezha:server:exec", "nezha:server:write"}, "server_ids": []int{7, 8}},
	} {
		b := nzBox(t)
		dir := vdPanel(t, b, who, goodExec())
		m, _ := b.startOK("task_start_vps_deploy", js(t, vdParams(nil)))
		st := b.waitFinal(m["task_id"].(string))
		calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
		if st["state"] != "failed" || st["result_code"] != nezha.DeployFailed || st["reason"] != reason || string(calls) != "D-meta.whoami\n" {
			t.Fatalf("%s: task %v %v %v calls %q", reason, st["state"], st["result_code"], st["reason"], calls)
		}
		stJSON, _ := json.Marshal(st)
		noPAT(t, "failed task", string(stJSON)+runDirDump(t, b.run)+treeDump(t, b.etc))
	}
}

// V25 #7: remote output with key material is never in log_tail.
func TestVPSDeployRemoteSecretOutputRedactedInLogTail(t *testing.T) {
	b := nzBox(t)
	leak := "nzp_" + "REMOTELEAK0008abcdef"
	exec := map[string]any{"exit_code": 0, "stdout": "-----BEGIN " + "PRIVATE KEY-----\nPrivate key: SECRETREMOTE1\n" + leak + "\nhomenet-deploy: done\n", "stderr": "PRIVATE KEY SECRETREMOTE2\n", "duration_ms": 1}
	vdPanel(t, b, goodDeployWhoami(), exec)
	m, _ := b.startOK("task_start_vps_deploy", js(t, vdParams(nil)))
	st := b.waitFinal(m["task_id"].(string))
	tail, _ := json.Marshal(st)
	for _, bad := range []string{"SECRETREMOTE", "REMOTELEAK", "PRIVATE KEY", "BEGIN"} {
		if strings.Contains(string(tail), bad) {
			t.Fatalf("task record carries %q", bad)
		}
	}
	if st["result_code"] != nezha.DeployOK {
		t.Fatalf("%v %v", st["result_code"], st["reason"])
	}
}

// V25 #2 / #3 / #5: closed whitelist, typed values, string session only,
// whitelisted VPS; every refusal writes nothing and echoes nothing.
func TestVPSDeployRejectsInvalidParamsInjectionAndUnknownKeys(t *testing.T) {
	t.Parallel() // rejection-only: own t.TempDir box, no task runner, no timing, no t.Setenv
	b := nzBox(t)
	fork := forkTrap(b)
	inval := []map[string]any{
		{"x": 1}, {"ubus_rpc_session": 1}, {"ubus_rpc_session": nil, "ubus_foo": "x"}, {"vps_id": "7"}, {"port": "443"},
		{"auto_import": "true"}, {"deploy_pat": 5}, {"deploy_pat": nil}, {"sni": nil}, {"command": "id"},
	}
	for _, e := range inval {
		m, raw, rc := b.call("task_start_vps_deploy", js(t, vdParams(e)))
		if rc != 0 || m["ok"] != false || m["code"] != "E_INVALID_PARAM" {
			t.Fatalf("keys %s: %v", paramKeys(js(t, vdParams(e))), m["code"])
		}
		noPAT(t, "invalid reply", raw)
	}
	for _, raw := range []string{"", "null", "[1]", "{} {}", `{"deploy_pat":"` + vdCanaryPAT + `"`} {
		if m, _, _ := b.call("task_start_vps_deploy", raw); m["code"] != "E_INVALID_PARAM" {
			t.Fatalf("raw input accepted: %v", m["code"])
		}
	}
	inj := []string{"a;b.com", "a|b.com", "$(id).com", "`id`.com", "a b.com", "a\nb.com", "a'b.com"}
	for _, v := range inj {
		for _, f := range []string{"sni", "dest", "node_name"} {
			val := v
			if f == "dest" {
				val = v + ":443"
			}
			m, raw, _ := b.call("task_start_vps_deploy", js(t, vdParams(map[string]any{f: val})))
			errs, _ := m["errors"].([]any)
			if m["code"] != "E_VALIDATION" || len(errs) != 1 || errs[0].(map[string]any)["path"] != f || strings.Contains(raw, "b.com") {
				t.Fatalf("%s injection: %v %v", f, m["code"], errs)
			}
			noPAT(t, "validation reply", raw)
		}
	}
	for field, e := range map[string]map[string]any{"vps_id": {"vps_id": 8}, "port": {"port": 80}, "protocol": {"protocol": "anytls"},
		"region": {"region": "XX"}, "deploy_pat": {"deploy_pat": "nzp_short"}} {
		m, raw, _ := b.call("task_start_vps_deploy", js(t, vdParams(e)))
		errs, _ := m["errors"].([]any)
		if m["code"] != "E_VALIDATION" || len(errs) != 1 || errs[0].(map[string]any)["path"] != field {
			t.Fatalf("%s: %v %v", field, m["code"], errs)
		}
		noPAT(t, "validation reply", raw)
	}
	if _, err := os.Stat(b.run); !os.IsNotExist(err) {
		t.Fatal("rejected deploy touched the run dir")
	}
	if _, err := os.Stat(fork); err == nil {
		t.Fatal("rejected deploy forked")
	}
}

func TestVPSDeployBusyAndPendingTxRefused(t *testing.T) {
	b := nzBox(t)
	os.WriteFile(filepath.Join(b.bdir, "tx-state.json"), []byte("{}\n"), 0o600)
	if m, raw, _ := b.call("task_start_vps_deploy", js(t, vdParams(nil))); m["code"] != "E_PENDING_TX" {
		t.Fatalf("pending tx: %v", m["code"])
	} else {
		noPAT(t, "pending reply", raw)
	}
}

// The CLI entry applies the same unfinished-transaction gate as rpcd: with
// tx-state present it answers E_PENDING_TX before reading the PAT and
// never calls curl.
func TestCLIVPSDeployPendingTxRefused(t *testing.T) {
	b := nzBox(t)
	mark := forkTrap(b)
	os.WriteFile(filepath.Join(b.bdir, "tx-state.json"), []byte("{}\n"), 0o600)
	cmd := exec.Command(os.Args[0], "vps", "deploy", "--vps-id", "7", "--port", "443", "--sni", "www.example.com",
		"--dest", "www.example.com:443", "--node-name", "jp1", "--region", "JP")
	cmd.Env = append(append([]string{}, b.env...), "SURFACE_TEST_AS_HOMENET=1")
	cmd.Stdin = strings.NewReader(vdCanaryPAT + "\n")
	var o, e strings.Builder
	cmd.Stdout, cmd.Stderr = &o, &e
	_ = cmd.Run()
	var m map[string]any
	if err := json.Unmarshal([]byte(o.String()), &m); err != nil || cmd.ProcessState.ExitCode() != 1 || m["ok"] != false || m["code"] != "E_PENDING_TX" {
		t.Fatalf("cli pending tx: rc=%d code=%v", cmd.ProcessState.ExitCode(), m["code"])
	}
	noPAT(t, "cli pending stdout", o.String())
	noPAT(t, "cli pending stderr", e.String())
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("pending-tx deploy forked")
	}
}

// Same gate with an empty stdin: a PAT read would fail first, so
// E_PENDING_TX here proves the pending-transaction check runs before the
// PAT is read.
func TestCLIVPSDeployPendingTxRefusedEmptyStdin(t *testing.T) {
	b := nzBox(t)
	mark := forkTrap(b)
	os.WriteFile(filepath.Join(b.bdir, "tx-state.json"), []byte("{}\n"), 0o600)
	cmd := exec.Command(os.Args[0], "vps", "deploy", "--vps-id", "7", "--port", "443", "--sni", "www.example.com",
		"--dest", "www.example.com:443", "--node-name", "jp1", "--region", "JP")
	cmd.Env = append(append([]string{}, b.env...), "SURFACE_TEST_AS_HOMENET=1")
	cmd.Stdin = strings.NewReader("")
	var o, e strings.Builder
	cmd.Stdout, cmd.Stderr = &o, &e
	_ = cmd.Run()
	var m map[string]any
	if err := json.Unmarshal([]byte(o.String()), &m); err != nil || cmd.ProcessState.ExitCode() != 1 || m["ok"] != false || m["code"] != "E_PENDING_TX" {
		t.Fatalf("cli pending tx (empty stdin): rc=%d code=%v", cmd.ProcessState.ExitCode(), m["code"])
	}
	noPAT(t, "cli pending empty-stdin stdout", o.String())
	noPAT(t, "cli pending empty-stdin stderr", e.String())
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("pending-tx deploy forked")
	}
}

// The runner refuses a secret for any other action and a deploy without one.
func TestVPSDeployRunnerRejectsMissingSecretAndForeignAction(t *testing.T) {
	r := nezha.DeployRequest{VPSID: 7, Port: 443, Protocol: nezha.DeployProtocol, SNI: "www.example.com", Dest: "www.example.com:443", NodeName: "jp1", Region: "JP"}
	if _, ok := vpsDeployAction(r.Params(), nil); ok {
		t.Fatal("deploy without a secret accepted")
	}
	pat := []byte(vdCanaryPAT)
	p := r.Params()
	p["sni"] = "a;b"
	if _, ok := vpsDeployAction(p, pat); ok {
		t.Fatal("invalid params accepted")
	}
	for _, c := range pat {
		if c != 0 {
			t.Fatal("refused secret not cleared")
		}
	}
}

// PR-C review P2-5, the PR-D contract: the LuCI form always sends all 9
// keys; for hysteria2 it sends sni "" and dest "". parseVPSDeploy accepts
// exactly that and refuses a non-empty sni or dest (E_VALIDATION path).
func TestVPSDeployParseHysteria2EmptySNIDestAcceptedNonEmptyRejected(t *testing.T) {
	ok9 := vdParams(map[string]any{"protocol": "hysteria2", "port": 8443, "sni": "", "dest": "", "node_name": "jp2", "auto_import": false})
	spec := vpsDeploySpec("hysteria2") // B1: common keys + the hysteria2 row
	if len(ok9) != 9 || len(ok9) != len(spec) {
		t.Fatalf("payload has %d keys", len(ok9))
	}
	for k := range ok9 {
		if _, known := spec[k]; !known {
			t.Fatalf("payload key %q is not a ubus key", k)
		}
	}
	req, pat, field, ok := parseVPSDeploy([]byte(js(t, ok9)))
	if !ok || field != "" || req.Protocol != nezha.DeployHy2 || req.SNI != "" || req.Dest != "" || req.Port != 8443 || req.NodeName != "jp2" || string(pat) != vdCanaryPAT {
		t.Fatalf("hysteria2 with empty sni/dest: ok=%v field=%q %+v", ok, field, req)
	}
	clear(pat)
	// B4 (Contract v2): a custom hysteria2 sni passing hy2_name is accepted;
	// an uppercase / IP-literal / secret-looking one is still refused.
	good := vdParams(map[string]any{"protocol": "hysteria2", "port": 8443, "sni": "edge.example.com", "dest": "", "node_name": "jp2", "auto_import": false})
	if req, pat, field, ok := parseVPSDeploy([]byte(js(t, good))); !ok || field != "" || req.SNI != "edge.example.com" {
		t.Fatalf("hysteria2 custom sni: ok=%v field=%q", ok, field)
	} else {
		clear(pat)
	}
	for f, v := range map[string]string{"sni": "Edge.example.com", "dest": "www.example.com:443"} {
		bad := vdParams(map[string]any{"protocol": "hysteria2", "port": 8443, "sni": "", "dest": "", "node_name": "jp2", "auto_import": false, f: v})
		_, pat, field, ok := parseVPSDeploy([]byte(js(t, bad)))
		if !ok || field != f || pat != nil {
			t.Fatalf("hysteria2 with %s set: ok=%v field=%q", f, ok, field)
		}
	}
	for _, missing := range []string{"sni", "dest"} {
		short := vdParams(map[string]any{"protocol": "hysteria2", "port": 8443, "sni": "", "dest": "", missing: nil})
		if _, _, _, ok := parseVPSDeploy([]byte(js(t, short))); ok {
			t.Fatalf("hysteria2 without the %s key accepted", missing)
		}
	}
}

// v1.3 B2: vless-ws-tls takes exactly the common keys + host, path,
// transport (all required strings); sni / dest are not its keys.
func TestVPSDeployParseWSTLS(t *testing.T) {
	ws := map[string]any{"protocol": "vless-ws-tls", "port": 443, "host": "edge.example.net", "path": "/edge-a1", "transport": "xhttp",
		"node_name": "jp3", "auto_import": false}
	full := vdParams(ws)
	delete(full, "sni")
	delete(full, "dest")
	req, pat, field, ok := parseVPSDeploy([]byte(js(t, full)))
	if !ok || field != "" || req.Protocol != nezha.DeployWSTLS || req.Host != "edge.example.net" || req.Path != "/edge-a1" || req.Transport != "xhttp" {
		t.Fatalf("ws-tls: ok=%v field=%q %+v", ok, field, req)
	}
	clear(pat)
	if p := req.Params(); p["host"] != "edge.example.net" || p["transport"] != "xhttp" || len(p) != 11 {
		t.Fatalf("task params %v", p)
	}
	for _, extra := range []map[string]any{{"sni": ""}, {"dest": ""}, {"host": nil}, {"path": 1}} {
		m := vdParams(ws)
		delete(m, "sni")
		delete(m, "dest")
		for k, v := range extra {
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		if _, _, _, ok := parseVPSDeploy([]byte(js(t, m))); ok {
			t.Fatalf("ws-tls with %v accepted", extra)
		}
	}
	for f, v := range map[string]string{"host": "Edge.example.net", "path": "/a b", "transport": "grpc"} {
		m := vdParams(ws)
		delete(m, "sni")
		delete(m, "dest")
		m[f] = v
		if _, pat, field, ok := parseVPSDeploy([]byte(js(t, m))); !ok || field != f || pat != nil {
			t.Fatalf("ws-tls bad %s: ok=%v field=%q", f, ok, field)
		}
	}
	// a ws-tls key on another protocol is not part of its closed key set
	m := vdParams(map[string]any{"protocol": "hysteria2", "port": 8443, "sni": "", "dest": "", "node_name": "jp2", "host": "edge.example.net"})
	if _, _, _, ok := parseVPSDeploy([]byte(js(t, m))); ok {
		t.Fatal("hysteria2 with host accepted")
	}
	base := []string{"--vps-id", "7", "--port", "443", "--node-name", "jp3", "--region", "JP", "--protocol", "vless-ws-tls"}
	r, ok := vpsDeployFlags(append(base, "--host", "edge.example.net", "--path", "/edge-a1", "--transport", "ws"))
	if !ok || r.Host != "edge.example.net" || r.Transport != "ws" {
		t.Fatalf("CLI ws-tls %+v %v", r, ok)
	}
	for _, args := range [][]string{append(base, "--host", "edge.example.net", "--path", "/x"),
		append(base, "--host", "edge.example.net", "--path", "/x", "--transport", "ws", "--sni", "www.example.com")} {
		if _, ok := vpsDeployFlags(args); ok {
			t.Fatalf("CLI accepted %v", args)
		}
	}
}

// PR-C: the CLI takes --protocol (default vless-reality); hysteria2 is
// valid without --sni / --dest and rejected with either of them.
func TestCLIVPSDeployFlagsHysteria2(t *testing.T) {
	base := []string{"--vps-id", "7", "--port", "8443", "--node-name", "jp2", "--region", "JP"}
	r, ok := vpsDeployFlags(append([]string{"--protocol", "hysteria2"}, base...))
	if !ok || r.Protocol != nezha.DeployHy2 || r.SNI != "" || r.Dest != "" {
		t.Fatalf("%+v %v", r, ok)
	}
	// B4: a custom --sni passing hy2_name is accepted (same Validate).
	if r, ok := vpsDeployFlags(append(append([]string{"--protocol", "hysteria2"}, base...), "--sni", "www.example.com")); !ok || r.SNI != "www.example.com" {
		t.Fatalf("hysteria2 custom --sni refused: %+v", r)
	}
	for _, extra := range [][]string{{"--sni", "WWW.example.com"}, {"--sni", "10.0.0.1"}, {"--dest", "www.example.com:443"}, {"--protocol", "tuic"}} {
		args := append(append([]string{"--protocol", "hysteria2"}, base...), extra...)
		if _, ok := vpsDeployFlags(args); ok {
			t.Fatalf("accepted %v", extra)
		}
	}
	if _, ok := vpsDeployFlags(base); ok {
		t.Fatal("vless-reality default without --sni/--dest accepted")
	}
	r, ok = vpsDeployFlags(append(base, "--sni", "www.example.com", "--dest", "www.example.com:443"))
	if !ok || r.Protocol != nezha.DeployProtocol {
		t.Fatalf("default protocol %+v %v", r, ok)
	}
}

func TestCLIVPSDeployPATOnlyFromStdinAndHelpV4(t *testing.T) {
	o, _, c := cliRun(t, nil, "help", "v4")
	if c != 0 || !strings.Contains(o, "vps deploy") || !strings.Contains(o, "nezha status | pull | import") {
		t.Fatalf("help v4 rc=%d", c)
	}
	if o, _, _ := cliRun(t, nil, "help"); o != cliUsage {
		t.Fatal("frozen help changed")
	}
	_, e, c := cliRun(t, nil, "vps", "deploy", "--vps-id", "7", "--port", "443", "--sni", "www.example.com", "--dest", "www.example.com:443",
		"--node-name", "jp1", "--region", "JP", "--deploy-pat", vdCanaryPAT)
	if c != 1 || !strings.Contains(e, "用法") {
		t.Fatalf("PAT flag accepted rc=%d", c)
	}
	noPAT(t, "cli stderr", e)
}
