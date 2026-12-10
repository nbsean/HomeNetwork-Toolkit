//go:build linux

package surface

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// T-C V2-4: nezha_status / nezha_import / task_start_nezha_pull through the
// real `__rpcd call` path. The panel is a fake curl on PATH answering
// synthetic MCP replies; the token canary is assembled at run time.

var (
	nzCanaryTok = "nzp_" + "CANARYNZPAT0009abcdefgh"
	nzPanelURL  = "https" + "://panel.example.invalid"
	nzNodeUUID  = "11111111-2222-4333-" + "8444-666666666666"
)

func nzNode(name string) map[string]any {
	return map[string]any{"name": name, "region": "JP", "protocol": "vless-reality", "server": "198.51.100.8",
		"port": "443", "uuid": nzNodeUUID, "public_key": strings.Repeat("D", 43)}
}

func nzExport(t *testing.T, id int, nodes ...map[string]any) []byte {
	canon, _ := nezha.CanonicalJSON(nodes)
	sum := sha256.Sum256(canon)
	b, _ := json.Marshal(map[string]any{"schema": nezha.ExportSchema, "version": 1, "vps_id": id,
		"generated_at": "2026-11-29T00:00:00Z", "nodes": nodes, "nodes_sha256": hex.EncodeToString(sum[:])})
	return b
}

// nzBox seeds a valid intent with a nezha section and both credentials.
func nzBox(t *testing.T) *cfgBox {
	b := newCfgBox(t)
	b.seed()
	b.ok("secret_set", map[string]any{"ref": "panel", "type": "url", "value": nzPanelURL})
	b.ok("secret_set", map[string]any{"ref": "pat", "type": "token", "value": nzCanaryTok})
	doc := minimalIntent()
	doc["nezha"] = map[string]any{"enabled": true, "panel_ref": "panel", "pat_ref": "pat", "vps_whitelist": []any{7}}
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": doc})
	return b
}

func writeCachedExport(t *testing.T, etc string, id int, raw []byte) {
	os.MkdirAll(nezha.CacheDir(etc), 0o700)
	os.Chmod(filepath.Join(etc, "cache"), 0o700)
	if err := os.WriteFile(nezha.ExportFile(etc, id), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// treeDump renders every path, mode and content under root.
func treeDump(t *testing.T, root string) string {
	var out []string
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		s := p + " " + fi.Mode().String()
		if fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			s += " " + string(b)
		}
		out = append(out, s)
		return nil
	})
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// forkTrap puts stub uci/curl/ubus/sh-free binaries on PATH that leave a
// marker when run.
func forkTrap(b *cfgBox) string {
	dir := filepath.Join(b.root, "trap")
	os.MkdirAll(dir, 0o700)
	mark := filepath.Join(b.root, "forked")
	for _, n := range []string{"curl", "uci", "ubus", "dmesg"} {
		os.WriteFile(filepath.Join(dir, n), []byte("#!/bin/sh\ntouch '"+mark+"'\n"), 0o755)
	}
	b.env = append(b.env, "PATH="+dir+":"+os.Getenv("PATH"))
	return mark
}

func TestNezhaStatusReadOnlyZeroForkZeroCredential(t *testing.T) {
	b := nzBox(t)
	mark := forkTrap(b)
	before := treeDump(t, b.root)
	m := b.ok("nezha_status", map[string]any{})
	if m["enabled"] != true || m["configured"] != true || m["export_path"] != nezha.ExportPath {
		t.Fatalf("status %v", m)
	}
	vps := m["vps"].([]any)
	if len(vps) != 1 || vps[0].(map[string]any)["status"] != "unknown" || vps[0].(map[string]any)["export_available"] != false {
		t.Fatalf("never pulled must be unknown: %v", vps)
	}
	_, raw, _ := b.call("nezha_status", "{}")
	for _, bad := range []string{"nzp_", "CANARY", "panel.example.invalid", nzNodeUUID, "Bearer"} {
		if strings.Contains(raw, bad) {
			t.Fatal("nezha_status carries credential content")
		}
	}
	if treeDump(t, b.root) != before {
		t.Fatal("nezha_status wrote something")
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("nezha_status forked")
	}
	b.fail("nezha_status", `{"x":1}`, "E_INVALID_PARAM")
	b.fail("nezha_status", `{"ubus_rpc_session":1}`, "E_INVALID_PARAM")
}

// PR-C: `homenet nezha export` prints the hysteria2 share URI of a cached
// export (CLI only: the 21 ubus methods and their shapes are unchanged);
// a vless-only selection, an unknown node or no cache fail closed.
func TestCLINezhaExportPrintsHysteria2URIOnly(t *testing.T) {
	b := nzBox(t)
	pin := strings.Repeat("0123456789abcdef", 4)
	hy := map[string]any{"name": "jp2", "region": "JP", "protocol": "hysteria2", "server": "198.51.100.9", "port": "8443",
		"password": "SynthHy2Pw-0001", "fingerprint": pin, "sni": "abcdefgh12.local"}
	env := []string{"HOMENET_ETC=" + b.etc}
	if _, _, c := cliRun(t, env, "nezha", "export", "--vps", "7"); c != 1 {
		t.Fatalf("no cache: rc=%d", c)
	}
	writeCachedExport(t, b.etc, 7, nzExport(t, 7, nzNode("jp1"), hy))
	o, e, c := cliRun(t, env, "nezha", "export", "--vps", "7")
	want := "hysteria2" + "://SynthHy2Pw-0001@198.51.100.9:8443/?pinSHA256=" + pin + "&sni=abcdefgh12.local#jp2\n"
	if c != 0 || o != want {
		t.Fatalf("rc=%d out=%q err=%q", c, o, e)
	}
	for _, bad := range []string{"insecure", "skip-cert", nzNodeUUID, "PRIVATE"} {
		if strings.Contains(o, bad) {
			t.Fatalf("export carries %s", bad)
		}
	}
	for _, args := range [][]string{{"--vps", "7", "--node", "jp1"}, {"--vps", "7", "--node", "nope"}, {"--vps", "8"}, {"--vps", "x"}} {
		if o, _, c := cliRun(t, env, append([]string{"nezha", "export"}, args...)...); c != 1 || strings.Contains(o, "://") {
			t.Fatalf("%v: rc=%d out=%q", args, c, o)
		}
	}
}

func TestNezhaImportWritesSecretsThenIntent(t *testing.T) {
	b := nzBox(t)
	writeCachedExport(t, b.etc, 7, nzExport(t, 7, nzNode("jp1"), nzNode("jp2")))
	m := b.ok("nezha_import", map[string]any{"vps_id": 7, "nodes": []any{"jp2"}})
	id := nezha.NodeID(7, "jp2")
	if m["revision"] != float64(2) || strings.Join(toStrings(m["imported"]), ",") != id {
		t.Fatalf("import %v", m)
	}
	sec, _ := os.ReadFile(filepath.Join(b.etc, "secrets.yaml"))
	doc, _ := os.ReadFile(filepath.Join(b.etc, "intent.json"))
	if !strings.Contains(string(sec), id+":") || !strings.Contains(string(doc), `"node_ref": "`+id+`"`) {
		t.Fatal("import did not write both files")
	}
	if strings.Contains(string(doc), nzNodeUUID) || strings.Contains(string(doc), "198.51.100.8") {
		t.Fatal("intent.json carries node parameters")
	}
	// import does not compile or apply: no staging, no live config
	for _, p := range []string{filepath.Join(b.root, "oc"), filepath.Join(b.root, "run")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("import touched %s", p)
		}
	}
	// re-import is idempotent (same id replaced, revision bumps)
	b.ok("nezha_import", map[string]any{"vps_id": 7})
	g := b.ok("intent_get", map[string]any{})
	nodes := g["intent"].(map[string]any)["self_nodes"].([]any)
	if len(nodes) != 3 {
		t.Fatalf("self_nodes %d", len(nodes))
	}
}

func TestNezhaImportRejections(t *testing.T) {
	t.Parallel() // rejection-only: own t.TempDir box, no task runner, no timing, no t.Setenv
	b := nzBox(t)
	b.fail("nezha_import", `{"vps_id":7}`, "E_NOT_FOUND")
	writeCachedExport(t, b.etc, 7, nzExport(t, 7, nzNode("jp1")))
	b.fail("nezha_import", `{"vps_id":8}`, "E_VALIDATION")
	b.fail("nezha_import", `{"vps_id":7,"nodes":["nope"]}`, "E_VALIDATION")
	b.fail("nezha_import", `{"vps_id":7,"nodes":[1]}`, "E_VALIDATION")
	b.fail("nezha_import", `{"vps_id":"7"}`, "E_INVALID_PARAM")
	b.fail("nezha_import", `{"vps_id":7,"x":1}`, "E_INVALID_PARAM")
	b.fail("nezha_import", `{}`, "E_INVALID_PARAM")
	tampered := nzExport(t, 7, nzNode("jp1"))
	tampered = []byte(strings.Replace(string(tampered), "198.51.100.8", "198.51.100.9", 1))
	writeCachedExport(t, b.etc, 7, tampered)
	before, _ := os.ReadFile(filepath.Join(b.etc, "secrets.yaml"))
	b.fail("nezha_import", `{"vps_id":7}`, "E_VALIDATION")
	after, _ := os.ReadFile(filepath.Join(b.etc, "secrets.yaml"))
	if string(before) != string(after) {
		t.Fatal("rejected import changed secrets.yaml")
	}
}

func TestNezhaImportBusyUnderCfgLock(t *testing.T) {
	b := nzBox(t)
	writeCachedExport(t, b.etc, 7, nzExport(t, 7, nzNode("jp1")))
	f, err := platform.TryLockFileNoFollow(filepath.Join(b.etc, ".cfg.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	before := treeDump(t, b.etc)
	b.fail("nezha_import", `{"vps_id":7}`, "E_BUSY")
	if treeDump(t, b.etc) != before {
		t.Fatal("busy import wrote")
	}
}

// In-process: the intent write fails after secrets.yaml was written; the
// vault is restored to its exact prior content within the same lock.
func TestNezhaImportRollsBackSecretsWhenIntentWriteFails(t *testing.T) {
	b := nzBox(t)
	writeCachedExport(t, b.etc, 7, nzExport(t, 7, nzNode("jp1")))
	t.Setenv("HOMENET_ETC", b.etc)
	secBefore, _ := os.ReadFile(filepath.Join(b.etc, "secrets.yaml"))
	docBefore, _ := os.ReadFile(filepath.Join(b.etc, "intent.json"))
	var order []string
	orig := nezhaSaveIntent
	t.Cleanup(func() { nezhaSaveIntent = orig })
	nezhaSaveIntent = func(dir string, doc map[string]any, rev int) error {
		sec, _ := os.ReadFile(filepath.Join(dir, "secrets.yaml"))
		if strings.Contains(string(sec), nezha.NodeID(7, "jp1")+":") {
			order = append(order, "secrets-written-first")
		}
		return errors.New("disk full")
	}
	out := runNezhaImport(map[string]any{"vps_id": json.Number("7")})
	if out["code"] != codeInternal || len(order) != 1 {
		t.Fatalf("out %v order %v", out["code"], order)
	}
	secAfter, _ := os.ReadFile(filepath.Join(b.etc, "secrets.yaml"))
	docAfter, _ := os.ReadFile(filepath.Join(b.etc, "intent.json"))
	if string(docAfter) != string(docBefore) || strings.Contains(string(secAfter), nezha.NodeID(7, "jp1")) {
		t.Fatal("rollback incomplete")
	}
	if string(secAfter) != string(secBefore) {
		t.Fatal("secrets.yaml differs from its prior content")
	}
	nezhaSaveIntent = intent.Save
	if out := runNezhaImport(map[string]any{"vps_id": json.Number("7")}); out["revision"] != 2 {
		t.Fatalf("retry after rollback: %v", out)
	}
}

// fakePanel installs a curl stub answering tools/call by tool name from
// reply files (body with __ID__ placeholder), printing the curl write-out
// trailer itself, and recording every argv/env.
func fakePanel(b *cfgBox, replies map[string]string) string {
	dir := filepath.Join(b.root, "panel")
	os.MkdirAll(dir, 0o700)
	for tool, body := range replies {
		os.WriteFile(filepath.Join(dir, "reply-"+tool), []byte(body), 0o600)
	}
	script := "#!/bin/sh\nD='" + dir + "'\n" +
		"printf '%s\\n' \"$@\" >> \"$D/argv\"\nenv >> \"$D/env\"\ncfg=$(cat)\n" +
		"tool=$(printf '%s' \"$cfg\" | sed -n 's/.*\\\\\"name\\\\\":\\\\\"\\([a-z.]*\\)\\\\\".*/\\1/p' | head -n1)\n" +
		"id=$(printf '%s' \"$cfg\" | sed -n 's/.*\\\\\"id\\\\\":\\([0-9]*\\).*/\\1/p' | head -n1)\n" +
		"echo \"$tool\" >> \"$D/calls\"\n" +
		"echo \"curl: (7) $(printf '%s' \"$cfg\" | grep -o 'nzp_[A-Za-z0-9]*')\" >&2\n" +
		"[ -f \"$D/reply-$tool\" ] || exit 7\n" +
		"sed \"s/__ID__/$id/\" \"$D/reply-$tool\"\nprintf '\\n200\\napplication/json'\n"
	os.WriteFile(filepath.Join(dir, "curl"), []byte(script), 0o755)
	b.env = append(b.env, "PATH="+dir+":"+os.Getenv("PATH"))
	return dir
}

func mcpReply(sc any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 0, "result": map[string]any{
		"content": []any{map[string]any{"type": "text", "text": "x"}}, "structuredContent": sc}})
	return strings.Replace(string(b), `"id":0`, `"id":__ID__`, 1)
}

func TestNezhaPullTaskEndToEnd(t *testing.T) {
	b := nzBox(t)
	exp := nzExport(t, 7, nzNode("jp1"))
	sum := sha256.Sum256(exp)
	dir := fakePanel(b, map[string]string{
		"meta.whoami": mcpReply(map[string]any{"user_id": 1, "is_admin": false, "token_id": 1, "scopes": []string{"nezha:server:read", "nezha:server:exec"}, "server_ids": []int{7}}),
		"server.list": mcpReply(map[string]any{"servers": []any{map[string]any{"id": 7, "name": "a", "online": true}}, "count": 1}),
		"fs.read":     mcpReply(map[string]any{"content": string(exp), "encoding": "utf8", "size": len(exp), "sha256": hex.EncodeToString(sum[:])}),
	})
	backups := treeDump(t, b.bdir)
	m, _ := b.startOK("task_start_nezha_pull", "{}")
	st := b.waitFinal(m["task_id"].(string))
	if st["state"] != "succeeded" || st["result_code"] != "NEZHA_OK" || st["deadline_seconds"] != float64(90) ||
		!strings.Contains(st["reason"].(string), "pat_scope_excessive") {
		t.Fatalf("task %v %v %v", st["state"], st["result_code"], st["reason"])
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if string(calls) != "meta.whoami\nserver.list\nfs.read\nfs.read\n" { // v2.3.0: + status.v1.json (read-only, optional)
		t.Fatalf("calls %q", calls)
	}
	argv, _ := os.ReadFile(filepath.Join(dir, "argv"))
	env, _ := os.ReadFile(filepath.Join(dir, "env"))
	for _, s := range []string{string(argv), string(env)} {
		for _, bad := range []string{"nzp_", "Bearer", "panel.example.invalid", "tools/call"} {
			if strings.Contains(s, bad) {
				t.Fatalf("argv/env carries %q", bad)
			}
		}
	}
	for _, need := range []string{"--max-redirs\n0\n", "--max-time\n15\n", "--max-filesize\n1048576\n", "-K\n-\n", "--proto\n=https\n"} {
		if !strings.Contains(string(argv), need) {
			t.Fatalf("argv missing %q", need)
		}
	}
	tail, _ := json.Marshal(st)
	if strings.Contains(string(tail), "nzp_") || strings.Contains(string(tail), "curl:") || strings.Contains(string(tail), nzNodeUUID) {
		t.Fatal("task record carries credential or stderr")
	}
	if treeDump(t, b.bdir) != backups {
		t.Fatal("pull touched the transaction directory")
	}
	s := b.ok("nezha_status", map[string]any{})
	v := s["vps"].([]any)[0].(map[string]any)
	ws := s["warnings"].([]any)
	if v["status"] != "online" || v["export_available"] != true || len(ws) != 1 || ws[0].(map[string]any)["code"] != "pat_scope_excessive" {
		t.Fatalf("status after pull %v %v", v, ws)
	}
	b.ok("nezha_import", map[string]any{"vps_id": 7})
}

func TestNezhaPullTaskUnknownKeepsLKG(t *testing.T) {
	b := nzBox(t)
	exp := nzExport(t, 7, nzNode("jp1"))
	writeCachedExport(t, b.etc, 7, exp)
	fakePanel(b, map[string]string{}) // every call: curl exit 7 (network)
	m, _ := b.startOK("task_start_nezha_pull", "{}")
	st := b.waitFinal(m["task_id"].(string))
	if st["state"] != "succeeded" || st["result_code"] != "NEZHA_UNKNOWN" {
		t.Fatalf("task %v %v", st["state"], st["result_code"])
	}
	s := b.ok("nezha_status", map[string]any{})
	v := s["vps"].([]any)[0].(map[string]any)
	if v["status"] != "unknown" || v["export_available"] != true {
		t.Fatalf("status %v", v)
	}
	if raw, _ := os.ReadFile(nezha.ExportFile(b.etc, 7)); string(raw) != string(exp) {
		t.Fatal("LKG export lost")
	}
}

func TestNezhaPullTaskNotConfigured(t *testing.T) {
	b := newCfgBox(t)
	m, _ := b.startOK("task_start_nezha_pull", "")
	st := b.waitFinal(m["task_id"].(string))
	if st["result_code"] != "NEZHA_UNKNOWN" || st["reason"] != "not_configured" {
		t.Fatalf("task %v %v", st["result_code"], st["reason"])
	}
	b.wantErr("task_start_nezha_pull", `{"vps_id":"7"}`, "E_INVALID_PARAM")
}

// v4.0.0: the console sees the stable discovery id, the archive preview and
// the candidate / archive / bilingual-label sections on the VPS node view.
func TestNodesViewV4States(t *testing.T) {
	s := &nezha.NodesStatus{
		Version: 2, GeneratedAt: "2026-12-10T00:00:00Z", FrontPort: 443, Firewall: "ufw",
		Nodes: []nezha.NodeStatus{{Name: "ex_vm_1", Protocol: "vmess", Port: 38080, Transport: "tcp", Source: "third",
			State: "stopped", Group: "g0123456789", Actions: []string{"takeover", "ignore", "archive"},
			ID: "0123456789abcdef",
			Preview: &nezha.ArchivePreview{ID: "a0123456789ab", Members: []string{"ex_vm_1"}, Type: "systemd",
				Unit: "/etc/systemd/system/x.service", Files: []string{"/srv/x/config.json"}}}},
		Candidates: []nezha.CandidateStatus{{Source: "disk", File: "/srv/legacy.json", Protocol: "vmess",
			Port: 12000, Reason: "no_runtime_or_owner_evidence", ReasonText: nezha.Label{ZH: "无运行证据", EN: "no runtime evidence"}}},
		Labels: &nezha.NodeLabels{CandidatesTitle: nezha.Label{ZH: "候选", EN: "Candidates"},
			ArchivesTitle: nezha.Label{ZH: "归档", EN: "Archives"}, Candidate: nezha.Label{ZH: "候选", EN: "Candidate"},
			Archive: nezha.Label{ZH: "归档", EN: "Archive"}, RestoreArchive: nezha.Label{ZH: "还原", EN: "Restore"},
			Files: nezha.Label{ZH: "文件", EN: "files"}, ArchiveHint: nezha.Label{ZH: "提示", EN: "hint"},
			RestoreHint: nezha.Label{ZH: "提示", EN: "hint"}},
	}
	v := nodesView(29, s, map[string]any{})
	list, _ := v["nodes"].([]any)
	if len(list) != 1 {
		t.Fatalf("nodes %+v", v["nodes"])
	}
	n := list[0].(map[string]any)
	if n["id"] != "0123456789abcdef" || n["archive_preview"] == nil {
		t.Fatalf("node view lost the v4 fields: %+v", n)
	}
	if v["candidates"] == nil || v["labels"] == nil {
		t.Fatalf("vps view lost candidates/labels: %+v", v)
	}
}
