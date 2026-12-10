package nezha

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// T-C V2-5: one-click deploy state machine against a synthetic panel.

var deployTok = "nzp_" + "DEPLOYCANARY0005abcdefgh"

func goodReq() DeployRequest {
	return DeployRequest{VPSID: 7, Port: 443, Protocol: DeployProtocol, SNI: "www.example.com",
		Dest: "www.example.com:443", NodeName: "jp1", Region: "JP"}
}

// deployPanel answers the deploy calls (deploy PAT) and records them.
type deployPanel struct {
	whoami   map[string]any
	tools    []string
	exec     execResult
	calls    []string
	tokens   []string
	writeBad bool
	wrote    string // fs.write path (B3b)
	longs    []bool
	delay    map[string]time.Duration // per tool, honours ctx
	disc     string                   // v2.2.0: content served by fs.read of DiscoveredPath ("" = tool error)
	reads    []string                 // v2.2.0: fs.read paths
}

func (p *deployPanel) call(ctx context.Context, url string, tok, body []byte, long bool) (platform.RPCReply, error) {
	p.tokens = append(p.tokens, string(tok))
	p.longs = append(p.longs, long)
	var req struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name string         `json:"name"`
			Args map[string]any `json:"arguments"`
		} `json:"params"`
	}
	if url != testURL+"/mcp" || json.Unmarshal(body, &req) != nil {
		return platform.RPCReply{}, fmt.Errorf("bad request")
	}
	if req.Method == "tools/list" {
		p.calls = append(p.calls, "tools/list")
		var ts []any
		for _, t := range p.tools {
			ts = append(ts, map[string]any{"name": t})
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": ts}})
		return platform.RPCReply{HTTPCode: 200, ContentType: "application/json", Body: b}, nil
	}
	p.calls = append(p.calls, req.Params.Name)
	if d := p.delay[req.Params.Name]; d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return platform.RPCReply{}, platform.ErrCurlFailed
		}
	}
	switch req.Params.Name {
	case "meta.whoami":
		return rpcOK(req.ID, p.whoami), nil
	case "fs.write":
		c, _ := req.Params.Args["content"].(string)
		p.wrote, _ = req.Params.Args["path"].(string)
		// S2-A: only the staging names are ever written; the final paths
		// are reached through the stage 3 mv -f alone.
		if long || (p.wrote != RemoteScript+StageSuffix && p.wrote != RemoteAcme+StageSuffix && p.wrote != RemoteDiscover+StageSuffix && p.wrote != RemoteNodes+StageSuffix) || req.Params.Args["mode"] != "0700" {
			return toolErr(req.ID), nil
		}
		sum := ScriptSHA256([]byte(c))
		if p.writeBad {
			sum = strings.Repeat("0", 64)
		}
		return rpcOK(req.ID, map[string]any{"size": len(c), "sha256": sum}), nil
	case "server.exec":
		args, _ := req.Params.Args["args"].([]any)
		if !long || req.Params.Args["cmd"] != "/bin/sh" || len(args) != 2 || args[0] != "-c" {
			return toolErr(req.ID), nil
		}
		p.calls[len(p.calls)-1] += "|" + args[1].(string)
		return rpcOK(req.ID, p.exec), nil
	case "fs.read": // v2.2.0: the discovery read (deploy PAT, read-side argv)
		path, _ := req.Params.Args["path"].(string)
		p.reads = append(p.reads, path)
		if long || path != DiscoveredPath || p.disc == "" {
			return toolErr(req.ID), nil
		}
		sum := ScriptSHA256([]byte(p.disc))
		return rpcOK(req.ID, map[string]any{"content": p.disc, "encoding": "utf8", "size": len(p.disc), "sha256": sum}), nil
	}
	return toolErr(req.ID), nil
}

func goodDeployPanel() *deployPanel {
	return &deployPanel{
		whoami: map[string]any{"scopes": []string{"nezha:server:exec", "nezha:server:write"}, "server_ids": []int{7}},
		tools:  []string{"meta.whoami", "fs.write", "server.exec", "fs.read"},
		exec:   execResult{ExitCode: 0, Out: "homenet-deploy: port 443 listening\n" + doneMarker + "\n"},
	}
}

type deployRun struct {
	out      DeployOutcome
	pat      []byte
	dp       *deployPanel
	ro       *panel
	log      []string
	imported int
}

func runDeploy(t *testing.T, etc string, req DeployRequest, dp *deployPanel, ro *panel) deployRun {
	t.Helper()
	r := deployRun{pat: []byte(deployTok), dp: dp, ro: ro}
	r.out = Deploy(context.Background(), DeploySpec{
		Req: req, PAT: r.pat, Script: []byte("#!/bin/sh\necho ok\n"), Call: dp.call,
		Pull:   PullSpec{Etc: etc, URL: testURL, Token: testTok, Whitelist: []int{7}, Call: ro.call},
		Import: func() string { r.imported++; return "" },
		Log:    func(s string) { r.log = append(r.log, s) },
	})
	return r
}

func zeroed(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func touchedVPS(calls []string) bool {
	for _, c := range calls {
		if c == "fs.write" || strings.HasPrefix(c, "server.exec") {
			return true
		}
	}
	return false
}

// Eval PR 1: the companion is optional. With it the run writes two scripts (the
// legacy deploy script first, then its own); without it exactly one fs.write is
// made, which is what every node action except "remove" now relies on.
func TestDeployUploadsCompanionOnlyWhenPresent(t *testing.T) {
	etc := t.TempDir()
	for _, c := range []struct {
		name      string
		companion []byte
		writes    int
	}{{"without", nil, 1}, {"with", []byte("#!/bin/sh\necho companion\n"), 2}} {
		dp := goodDeployPanel()
		out := Deploy(context.Background(), DeploySpec{
			Req: goodReq(), PAT: []byte(deployTok), Script: []byte("#!/bin/sh\necho ok\n"),
			Companion: c.companion, Call: dp.call,
			Pull: PullSpec{Etc: etc, URL: testURL, Token: testTok, Whitelist: []int{7}, Call: goodPanel(t).call},
			Log:  func(string) {},
		})
		if out.ResultCode != DeployOK {
			t.Fatalf("%s: %+v", c.name, out)
		}
		n := 0
		for _, call := range dp.calls {
			if call == "fs.write" {
				n++
			}
		}
		if n != c.writes {
			t.Fatalf("%s companion: %d fs.write, want %d (%v)", c.name, n, c.writes, dp.calls)
		}
	}
}

func TestDeployOKPullsBackReadOnlyAndClearsPAT(t *testing.T) {
	etc := t.TempDir()
	r := runDeploy(t, etc, goodReq(), goodDeployPanel(), goodPanel(t))
	if r.out.ResultCode != DeployOK || r.out.Reason != "" || r.imported != 0 {
		t.Fatalf("outcome %+v imported %d", r.out, r.imported)
	}
	if strings.Join(r.dp.calls, ",") != "meta.whoami,tools/list,fs.write,server.exec|"+installPrefix(RemoteScript)+mustCmd(t, goodReq()) {
		t.Fatalf("calls %v", r.dp.calls)
	}
	if r.dp.wrote != RemoteScript+StageSuffix {
		t.Fatalf("wrote %q", r.dp.wrote)
	}
	for _, tok := range r.dp.tokens {
		if tok != deployTok {
			t.Fatal("deploy calls must use the deploy token")
		}
	}
	for _, c := range r.ro.calls {
		if strings.HasPrefix(c, "fs.write") || strings.HasPrefix(c, "server.exec") {
			t.Fatal("read-only pull issued a write tool")
		}
	}
	if !zeroed(r.pat) {
		t.Fatal("deploy PAT not cleared")
	}
	if _, reject, err := ReadExport(etc, 7); err != nil || reject != "" {
		t.Fatalf("cache not refreshed: %v %s", err, reject)
	}
}

func TestDeployAutoImportRunsImportOnce(t *testing.T) {
	req := goodReq()
	req.AutoImport = true
	r := runDeploy(t, t.TempDir(), req, goodDeployPanel(), goodPanel(t))
	if r.out.ResultCode != DeployImported || r.imported != 1 {
		t.Fatalf("outcome %+v imported %d", r.out, r.imported)
	}
}

// R4: the PAT must be limited to exactly the target server.
func TestDeployRejectsPATNotLimitedToTargetServer(t *testing.T) {
	for want, ids := range map[string][]int{
		"pat_scope_unbounded":        nil,
		"pat_scope_multiple_servers": {7, 8},
		"pat_scope_wrong_server":     {8},
	} {
		dp := goodDeployPanel()
		dp.whoami["server_ids"] = ids
		r := runDeploy(t, t.TempDir(), goodReq(), dp, goodPanel(t))
		if r.out.ResultCode != DeployFailed || r.out.Reason != want || r.out.Stage != 1 || touchedVPS(dp.calls) || !zeroed(r.pat) {
			t.Fatalf("%s: outcome %+v calls %v", want, r.out, dp.calls)
		}
	}
}

// V25 #6: read-only or single-scope tokens fail before any VPS call.
func TestDeployRejectsInsufficientScope(t *testing.T) {
	for _, scopes := range [][]string{{"nezha:server:read"}, {"nezha:server:exec"}, {"nezha:server:write"}, {"nezha:server:read", "nezha:inventory:read"}} {
		dp := goodDeployPanel()
		dp.whoami["scopes"] = scopes
		r := runDeploy(t, t.TempDir(), goodReq(), dp, goodPanel(t))
		if r.out.Reason != "pat_scope_insufficient" || touchedVPS(dp.calls) {
			t.Fatalf("%v: %+v %v", scopes, r.out, dp.calls)
		}
	}
	dp := goodDeployPanel()
	dp.whoami["scopes"] = []string{"nezha:server:*"}
	if r := runDeploy(t, t.TempDir(), goodReq(), dp, goodPanel(t)); r.out.ResultCode != DeployOK {
		t.Fatalf("resource wildcard: %+v", r.out)
	}
}

func TestDeployRejectsMissingWriteTools(t *testing.T) {
	dp := goodDeployPanel()
	dp.tools = []string{"meta.whoami", "fs.read"}
	r := runDeploy(t, t.TempDir(), goodReq(), dp, goodPanel(t))
	if r.out.Reason != "tools_missing" || touchedVPS(dp.calls) {
		t.Fatalf("%+v %v", r.out, dp.calls)
	}
}

// V25 #2: a VPS outside the intent whitelist is refused with zero calls.
func TestDeployRejectsNonWhitelistedVPS(t *testing.T) {
	req := goodReq()
	req.VPSID = 9
	dp := goodDeployPanel()
	dp.whoami["server_ids"] = []int{9}
	r := runDeploy(t, t.TempDir(), req, dp, goodPanel(t))
	if r.out.Reason != "vps_not_whitelisted" || len(dp.calls) != 0 || !zeroed(r.pat) {
		t.Fatalf("%+v %v", r.out, dp.calls)
	}
}

// V25 #3: shell metacharacters in sni / dest / node_name fail validation.
func TestDeployRejectsShellInjectionFields(t *testing.T) {
	bad := []string{"a;b.com", "a|b.com", "$(id).com", "`id`.com", "a b.com", "a\nb.com", "a'b.com", "a&b.com", "a>b.com", "../x.com"}
	for _, v := range bad {
		for _, field := range []string{"sni", "dest", "node_name"} {
			r := goodReq()
			switch field {
			case "sni":
				r.SNI = v
			case "dest":
				r.Dest = v + ":443"
			case "node_name":
				r.NodeName = v
			}
			if got := r.Validate(); got != field {
				t.Fatalf("%s=%q accepted (%q)", field, v, got)
			}
			if _, ok := renderCommand(r); ok {
				t.Fatal("renderCommand accepted an invalid request")
			}
		}
	}
	for _, d := range []string{"www.example.com", "www.example.com:0", "www.example.com:65536", "www.example.com:080", ":443", "x.com:443:1"} {
		r := goodReq()
		r.Dest = d
		if r.Validate() != "dest" {
			t.Fatalf("dest %q accepted", d)
		}
	}
	for _, p := range []int{0, 80, 1023, 65536, -1} {
		r := goodReq()
		r.Port = p
		if r.Validate() != "port" {
			t.Fatalf("port %d accepted", p)
		}
	}
	for _, f := range []func(*DeployRequest){
		func(r *DeployRequest) { r.Protocol = "anytls" }, func(r *DeployRequest) { r.Region = "XX" },
		func(r *DeployRequest) { r.NodeName = "Upper" }, func(r *DeployRequest) { r.VPSID = 0 },
	} {
		r := goodReq()
		f(&r)
		if r.Validate() == "" {
			t.Fatalf("invalid request accepted: %+v", r)
		}
	}
}

func mustCmd(t *testing.T, r DeployRequest) string {
	t.Helper()
	c, ok := renderCommand(r)
	if !ok {
		t.Fatal("render")
	}
	return c
}

// R8: the command is the compile-time template, every field quoted.
func TestDeployCommandTemplateConstantQuotesEveryField(t *testing.T) {
	got := mustCmd(t, goodReq())
	want := "exec '/var/lib/homenet-deploy/deploy-node.sh' --protocol 'vless-reality' --port '443' --sni 'www.example.com' --dest 'www.example.com:443' --node-name 'jp1' --region 'JP' --vps-id '7'"
	if got != want {
		t.Fatalf("command %q", got)
	}
	if strings.Count(deployCommand, "%s") != 7 || !strings.HasPrefix(deployCommand, "exec '"+RemoteScript+"' ") {
		t.Fatal("template shape")
	}
	if p := installPrefix(RemoteScript); p != "mv -f '/var/lib/homenet-deploy/deploy-node.sh.new' '/var/lib/homenet-deploy/deploy-node.sh' && " {
		t.Fatalf("install prefix %q", p)
	}
	if q := shellQuote(`a'b;$(c)`); q != `'a'\''b;$(c)'` {
		t.Fatalf("quote %s", q)
	}
	for _, s := range []string{";", "|", "$(", "`", "&", "\n"} {
		if strings.Contains(got, s) {
			t.Fatalf("metachar %q in command", s)
		}
	}
}

func hy2Req() DeployRequest {
	return DeployRequest{VPSID: 7, Port: 8443, Protocol: DeployHy2, NodeName: "jp2", Region: "JP"}
}

// PR-C: the deploy protocol set is closed {vless-reality, hysteria2}; the
// template gains --protocol (golden), the 8 task params keep their keys.
func TestDeployHysteria2CommandGoldenAndParams(t *testing.T) {
	got := mustCmd(t, hy2Req())
	want := "exec '/var/lib/homenet-deploy/deploy-node.sh' --protocol 'hysteria2' --port '8443' --sni '' --dest '' --node-name 'jp2' --region 'JP' --vps-id '7'"
	if got != want {
		t.Fatalf("command %q", got)
	}
	r := hy2Req()
	r.AutoImport = true
	back, ok := ParseDeployParams(r.Params())
	if !ok || back != r || len(r.Params()) != 8 {
		t.Fatalf("%+v %v", back, ok)
	}
	keys := []string{}
	for k := range r.Params() {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "auto_import,dest,node_name,port,protocol,region,sni,vps_id" {
		t.Fatalf("param keys %v", keys)
	}
}

// PR-C: hysteria2 rejects a caller sni or dest (the VPS generates the
// certificate name; nothing is proxied to a dest); protocols outside the
// closed set (tuic, anytls, case variants) are rejected.
func TestDeployRejectsHysteria2DestSNIAndUnknownProtocol(t *testing.T) {
	for _, c := range []struct {
		f    func(*DeployRequest)
		want string
	}{
		{func(r *DeployRequest) { r.Dest = "www.example.com:443" }, "dest"},
		{func(r *DeployRequest) { r.SNI = "WWW.example.com" }, "sni"}, // B4: a custom sni must pass hy2Name
		{func(r *DeployRequest) { r.SNI = "a;b" }, "sni"},
		{func(r *DeployRequest) { r.Port = 80 }, "port"},
		{func(r *DeployRequest) { r.NodeName = "Bad" }, "node_name"},
		{func(r *DeployRequest) { r.Protocol = "tuic" }, "protocol"},
		{func(r *DeployRequest) { r.Protocol = "anytls" }, "protocol"},
		{func(r *DeployRequest) { r.Protocol = "Hysteria2" }, "protocol"},
		{func(r *DeployRequest) { r.Protocol = "" }, "protocol"},
	} {
		r := hy2Req()
		c.f(&r)
		if got := r.Validate(); got != c.want {
			t.Fatalf("%+v: got %q want %q", r, got, c.want)
		}
		if _, ok := renderCommand(r); ok {
			t.Fatal("renderCommand accepted an invalid request")
		}
	}
	r := goodReq()
	r.SNI, r.Dest = "", ""
	if r.Validate() != "sni" {
		t.Fatal("vless-reality without sni accepted")
	}
}

// PR-C: a hysteria2 deploy is found in the pulled export by its own
// protocol (a vless node of the same name does not satisfy it).
func TestDeployHysteria2FindsOwnProtocolNode(t *testing.T) {
	ro := goodPanel(t)
	ro.files[7] = exportDoc(t, 7, nodeFields("jp2"))
	if r := runDeploy(t, t.TempDir(), hy2Req(), goodDeployPanel(), ro); r.out.Reason != "export_node_missing" {
		t.Fatalf("%+v", r.out)
	}
	ro = goodPanel(t)
	ro.files[7] = exportDoc(t, 7, nodeFields("jp1"), hy2Node("jp2"))
	if r := runDeploy(t, t.TempDir(), hy2Req(), goodDeployPanel(), ro); r.out.ResultCode != DeployOK {
		t.Fatalf("%+v", r.out)
	}
}

// V25 #7: remote output with key material or tokens never reaches the log.
func TestDeployRemoteOutputRedacted(t *testing.T) {
	dp := goodDeployPanel()
	leak := "nzp_" + "LEAKLEAKLEAK0009xyz"
	dp.exec.Out = "-----BEGIN " + "PRIVATE KEY-----\nprivateKey: SECRETSECRET\nAuthorization: Bearer " + leak + "\n" + leak + "\nuuid " + testUUID + "\n" + doneMarker + "\n"
	dp.exec.ErrOut = "PRIVATE KEY again SECRETSECRET\n"
	r := runDeploy(t, t.TempDir(), goodReq(), dp, goodPanel(t))
	all := strings.Join(r.log, "\n")
	for _, bad := range []string{"SECRETSECRET", "LEAKLEAK", "PRIVATE KEY", "nzp_", testUUID, "Bearer"} {
		if strings.Contains(all, bad) {
			t.Fatalf("log carries %q", bad)
		}
	}
	if r.out.ResultCode != DeployOK {
		t.Fatalf("%+v", r.out)
	}
}

func TestDeployRemoteFailureAndUploadMismatchFail(t *testing.T) {
	dp := goodDeployPanel()
	dp.exec = execResult{ExitCode: 3, ErrOut: "homenet-deploy: ERROR xray sha256 mismatch\n"}
	if r := runDeploy(t, t.TempDir(), goodReq(), dp, goodPanel(t)); r.out.Reason != "remote_exit_3" || r.out.Stage != 3 || !zeroed(r.pat) {
		t.Fatalf("%+v", r.out)
	}
	dp = goodDeployPanel()
	dp.exec.Out = "partial\n"
	if r := runDeploy(t, t.TempDir(), goodReq(), dp, goodPanel(t)); r.out.Reason != "remote_incomplete" {
		t.Fatalf("%+v", r.out)
	}
	dp = goodDeployPanel()
	dp.writeBad = true
	// S2-A: a sha mismatch never renames; only the staging file is removed.
	if r := runDeploy(t, t.TempDir(), goodReq(), dp, goodPanel(t)); r.out.Reason != "fs_write_"+RejectTransport ||
		len(dp.calls) != 4 || dp.calls[3] != "server.exec|rm -f '/var/lib/homenet-deploy/deploy-node.sh.new'" {
		t.Fatalf("%+v %v", r.out, dp.calls)
	}
}

// V25 #8: a pulled export with private material or a bad checksum is
// rejected whole: the deploy fails and no import runs.
func TestDeployRejectsTaintedExport(t *testing.T) {
	priv := nodeFields("jp1")
	priv["private_key"] = strings.Repeat("C", 43)
	tampered := exportDoc(t, 7, nodeFields("jp1"))
	tampered = []byte(strings.Replace(string(tampered), "198.51.100.9", "198.51.100.10", 1))
	for name, doc := range map[string][]byte{"private": exportDoc(t, 7, priv), "checksum": tampered} {
		ro := goodPanel(t)
		ro.files[7] = doc
		req := goodReq()
		req.AutoImport = true
		r := runDeploy(t, t.TempDir(), req, goodDeployPanel(), ro)
		if r.out.ResultCode != DeployFailed || r.out.Stage != 5 || r.imported != 0 {
			t.Fatalf("%s: %+v imported %d", name, r.out, r.imported)
		}
	}
	ro := goodPanel(t)
	ro.files[7] = exportDoc(t, 7, nodeFields("other"))
	if r := runDeploy(t, t.TempDir(), goodReq(), goodDeployPanel(), ro); r.out.Reason != "export_node_missing" {
		t.Fatalf("%+v", r.out)
	}
}

func TestDeployRejectsInvalidPATAndScript(t *testing.T) {
	dp := goodDeployPanel()
	out := Deploy(context.Background(), DeploySpec{Req: goodReq(), PAT: []byte("nzp_short"), Script: []byte("x"), Call: dp.call,
		Pull: PullSpec{URL: testURL, Whitelist: []int{7}}})
	if out.Reason != "deploy_pat" || len(dp.calls) != 0 {
		t.Fatalf("%+v", out)
	}
	out = Deploy(context.Background(), DeploySpec{Req: goodReq(), PAT: []byte(deployTok), Script: []byte("a\x00b"), Call: dp.call,
		Pull: PullSpec{URL: testURL, Whitelist: []int{7}}})
	if out.Reason != "script" || len(dp.calls) != 0 {
		t.Fatalf("%+v", out)
	}
}

func TestDeployParamsRoundTripAndUnknownRejected(t *testing.T) {
	r := goodReq()
	r.AutoImport = true
	back, ok := ParseDeployParams(r.Params())
	if !ok || back != r {
		t.Fatalf("%+v %v", back, ok)
	}
	p := r.Params()
	p["extra"] = "1"
	if _, ok := ParseDeployParams(p); ok {
		t.Fatal("unknown param accepted")
	}
	p = r.Params()
	p["sni"] = "a;b"
	if _, ok := ParseDeployParams(p); ok {
		t.Fatal("invalid param accepted")
	}
	for k := range r.Params() {
		if strings.Contains(k, "pat") {
			t.Fatal("params carry the PAT")
		}
	}
}

// R8: the script's export path and remote path equal the Go constants.
func TestDeployScriptPathsMatchExportPathConstant(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(ScriptRel)))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`EXPORT="$R` + ExportPath + `"`, `SELF="$R` + RemoteScript + `"`} {
		if strings.Count(s, want) != 1 {
			t.Fatalf("script lacks %q", want)
		}
	}
	n := 0
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			n += strings.Count(l, "nodes.v1.json")
		}
	}
	if n != 1 {
		t.Fatalf("export path spelled %d times outside comments", n)
	}
	if !scriptOK(b) {
		t.Fatal("packaged script fails the upload check (printable ASCII, size)")
	}
	if ExportPath != "/etc/homenet-export/nodes.v1.json" || filepath.Base(RemoteScript) != filepath.Base(ScriptRel) {
		t.Fatal("constants")
	}
}

// Design decision Q1: fs.write uses the read-side argv (long=false, 15 s),
// only server.exec the long one (170 s); the read-only pull never does.
func TestDeployOnlyServerExecUsesLongArgv(t *testing.T) {
	r := runDeploy(t, t.TempDir(), goodReq(), goodDeployPanel(), goodPanel(t))
	if r.out.ResultCode != DeployOK || len(r.dp.longs) != len(r.dp.calls) {
		t.Fatalf("%+v %v", r.out, r.dp.calls)
	}
	for i, c := range r.dp.calls {
		if r.dp.longs[i] != strings.HasPrefix(c, "server.exec") {
			t.Fatalf("call %s long=%v", c, r.dp.longs[i])
		}
	}
}

// Design decision Q2: a slow stage exhausts the 270 s deploy budget before the
// next stage; the deploy settles VPS_DEPLOY_FAILED / deploy_budget (never
// a timeout) without starting that stage. A fake clock advances per call.
func TestDeployBudgetStopsBeforeSlowStage(t *testing.T) {
	if DeployBudget != 270*time.Second || needPreflight+needUpload+needExec+needPull > DeployBudget {
		t.Fatalf("budget %v", DeployBudget)
	}
	cases := map[string]struct {
		slow  string
		cost  time.Duration
		stage int
		calls string
	}{
		"exec_not_started":   {"fs.write", 110 * time.Second, 3, "meta.whoami,tools/list,fs.write"},
		"pull_not_started":   {"server.exec", 265 * time.Second, 5, "meta.whoami,tools/list,fs.write,server.exec"},
		"upload_not_started": {"meta.whoami", 260 * time.Second, 2, "meta.whoami,tools/list"},
	}
	for name, c := range cases {
		now := time.Unix(1_800_000_000, 0)
		dp := goodDeployPanel()
		clock := func() time.Time { return now }
		call := func(ctx context.Context, url string, tok, body []byte, long bool) (platform.RPCReply, error) {
			rep, err := dp.call(ctx, url, tok, body, long)
			if strings.HasPrefix(dp.calls[len(dp.calls)-1], c.slow) {
				now = now.Add(c.cost)
			}
			return rep, err
		}
		ro := goodPanel(t)
		pat := []byte(deployTok)
		out := Deploy(context.Background(), DeploySpec{Req: goodReq(), PAT: pat, Script: []byte("#!/bin/sh\necho ok\n"), Call: call,
			Pull: PullSpec{Etc: t.TempDir(), URL: testURL, Token: testTok, Whitelist: []int{7}, Call: ro.call}, Now: clock})
		got := strings.Join(dp.calls, ",")
		if i := strings.Index(got, "|"); i >= 0 {
			got = got[:i]
		}
		if out.ResultCode != DeployFailed || out.Reason != ReasonBudget || out.Stage != c.stage || got != c.calls || !zeroed(pat) {
			t.Fatalf("%s: %+v calls %v", name, out, dp.calls)
		}
		if c.stage == 5 && len(ro.calls) != 0 {
			t.Fatalf("%s: pull ran %v", name, ro.calls)
		}
	}
}

// Q2: a stage still running when the budget deadline passes is cut off and
// settles deploy_budget, not a transport failure or a task timeout (the
// stage checks see a frozen clock; the deadline is a short real one). The
// pull is handed at most the remaining time.
func TestDeployBudgetCutsRunningStage(t *testing.T) {
	dp := goodDeployPanel()
	dp.delay = map[string]time.Duration{"server.exec": time.Minute}
	pat := []byte(deployTok)
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	out := Deploy(ctx, DeploySpec{Req: goodReq(), PAT: pat, Script: []byte("#!/bin/sh\necho ok\n"), Call: dp.call,
		Pull: PullSpec{Etc: t.TempDir(), URL: testURL, Token: testTok, Whitelist: []int{7}, Call: goodPanel(t).call},
		Now:  func() time.Time { return t0 }})
	if out.ResultCode != DeployFailed || out.Reason != ReasonBudget || out.Stage != 3 || time.Since(t0) > 10*time.Second || !zeroed(pat) {
		t.Fatalf("%+v after %v", out, time.Since(t0))
	}
	if pullBudget(5*time.Second) != 5*time.Second || pullBudget(DeployBudget) != PullBudget {
		t.Fatal("pull budget not capped by the remaining deploy time")
	}
}

// Ruling closure 1: an exhausted pull budget settles NEZHA_UNKNOWN.
func TestPullBudgetExceededReturnsUnknown(t *testing.T) {
	etc := t.TempDir()
	slow := func(ctx context.Context, url, tok string, body []byte) (platform.RPCReply, error) {
		<-ctx.Done()
		return platform.RPCReply{}, platform.ErrCurlFailed
	}
	t0 := time.Now()
	o := Pull(context.Background(), PullSpec{Etc: etc, URL: testURL, Token: testTok, Whitelist: []int{7, 8}, Call: slow, Budget: 50 * time.Millisecond})
	if o.ResultCode != ResultUnknown || o.Reason != "pull_budget" || time.Since(t0) > 5*time.Second {
		t.Fatalf("%+v", o)
	}
	for _, v := range o.State.VPS {
		if v.Status != StatusUnknown {
			t.Fatalf("vps %+v", v)
		}
	}
	if PullBudget < 75*time.Second || PullBudget > 80*time.Second {
		t.Fatalf("budget %v", PullBudget)
	}
}

// Ruling closure 4: a failed server.list still reads every export
// (status stays unknown, the export is cached).
func TestPullServerListFailureStillReadsExport(t *testing.T) {
	p := goodPanel(t)
	p.fail = map[string]func(int) platform.RPCReply{"server.list": toolErr}
	o := pull(t, t.TempDir(), p, 7)
	v := o.State.VPS[0]
	if v.Status != StatusUnknown || !v.ExportFresh || o.ResultCode != ResultOK {
		t.Fatalf("%+v %s", v, o.ResultCode)
	}
}
