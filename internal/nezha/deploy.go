package nezha

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// One-click VPS deploy (T-C V2-5). The deploy state machine runs in the
// __task-run process with a one-time operator token (deploy PAT) that
// arrives through an anonymous pipe and lives only in a byte slice:
//
//  1. meta.whoami + tools/list with the deploy PAT: the token must be
//     limited to exactly the target server and hold nezha:server:exec and
//     nezha:server:write, and the panel must list fs.write and server.exec.
//     Anything else fails before the VPS is touched.
//  2. fs.write of the packaged script to the staging name RemoteScript +
//     StageSuffix (0700) and a sha256 check of the panel's reply (on a
//     mismatch the staging file is removed and nothing is renamed).
//  3. server.exec of installPrefix (mv -f onto RemoteScript) followed by
//     the compile-time command template deployCommand; every argument is
//     a whitelisted request field, shell-quoted.
//  4. (VPS side) the script writes ExportPath.
//  5. the deploy PAT is cleared; the persisted read-only PAT pulls the
//     export back through Pull (schema + sha256 checked LKG cache). With
//     auto_import the caller's import (nezha_import write order) runs.
//     Nothing ever syncs or applies.
//
// Upstream behaviour this binds to (nezhahq/nezha release v2.8.3, same
// commit as mcp.go): mcp_tools_fs.go registers "fs.write" (scope
// nezha:server:write; args server_id, path, content, encoding, mode,
// create_dirs; result {size, sha256}); mcp_tools_exec.go registers
// "server.exec" (scope nezha:server:exec; args server_id, cmd, args[],
// timeout_seconds 1..300; result {exit_code, stdout, stderr, timed_out};
// the agent runs cmd with args directly, without a shell); mcp.go answers
// "tools/list" with result.tools[].name; model/api_token.go treats an
// empty server list as "every server".

// Deploy constants.
const (
	// RemoteScript is the VPS-side path of the deploy script.
	RemoteScript = "/var/lib/homenet-deploy/deploy-node.sh"
	// ScriptRel is the packaged script below the share directory.
	ScriptRel = "vps/deploy-node.sh"
	// DeployProtocol is the default protocol (CLI without --protocol).
	DeployProtocol = "vless-reality"
	// DeployHy2 is the second protocol: the VPS script generates the
	// certificate name, so its sni and dest are empty.
	DeployHy2 = "hysteria2"
	// MaxScriptBytes caps the packaged script.
	MaxScriptBytes = 128 << 10
	// execTimeout is the server.exec timeout_seconds.
	execTimeout = 150
	// DeployBudget is the overall time budget of one deploy (design decision
	// Q2): it ends well before the 300 s task deadline, so an exhausted
	// budget always settles VPS_DEPLOY_FAILED (reason deploy_budget) and
	// never a timed-out task.
	DeployBudget = 270 * time.Second
)

// Minimum remaining budget checked before each stage starts: stage 1 is
// two 15 s calls, stage 2 one 15 s call (fs.write uses the read-side
// argv), stage 3 the single 170 s server.exec (the only exception to the
// read-side --max-time 15: remote exec timeout 150 s + margin), stage 5
// needs at least needPull for the read-only pull, which then gets the
// remaining time capped at PullBudget. Worst case 30+15+170 = 215 s leaves
// >= 55 s within DeployBudget.
const (
	needPreflight = 30 * time.Second
	needUpload    = 15 * time.Second
	needExec      = 170 * time.Second
	needPull      = 10 * time.Second
)

// ReasonBudget is the failure reason of an exhausted deploy budget.
const ReasonBudget = "deploy_budget"

// deployCommand is the only command ever sent to server.exec (as
// `/bin/sh -c <command>`). It is a compile-time constant; renderCommand
// fills each %s with one shell-quoted, whitelist-validated field.
const deployCommand = "exec '" + RemoteScript + "' --protocol %s --port %s --sni %s --dest %s --node-name %s --region %s --vps-id %s"

// deployCommandWSTLS is the vless-ws-tls template (v1.3 B2): host, path
// and transport replace sni and dest; the TLS pair stays at the script's
// default location for --host (the router never sends a path for it).
const deployCommandWSTLS = "exec '" + RemoteScript + "' --protocol %s --port %s --host %s --path %s --transport %s --node-name %s --region %s --vps-id %s"

// Deploy result codes.
const (
	DeployOK       = "VPS_DEPLOY_OK"
	DeployImported = "VPS_DEPLOY_IMPORTED"
	DeployFailed   = "VPS_DEPLOY_FAILED"
)

// Required scopes of the deploy PAT.
const (
	scopeExec  = "nezha:server:exec"
	scopeWrite = "nezha:server:write"
	scopeRead  = "nezha:server:read" // v2.3.2: discovery reads its result back
)

var (
	reDeployHost = regexp.MustCompile(`^[a-zA-Z0-9.-]{3,128}$`)
)

// DeployRequest is the validated whitelist of task_start_vps_deploy, and
// with Mode set (B4) of task_start_vps_cleanup (cleanup.go).
type DeployRequest struct {
	VPSID, Port                                 int
	Protocol, SNI, Dest, NodeName, Region, Mode string
	Host, Path, Transport                       string // vless-ws-tls only (B2); Host also renew (B3b)
	AutoImport                                  bool
	Force                                       bool // renew --force (B3b, operator-only)
	// v2.3.0 nodes mode: the node-manager action and its closed options
	NodeAction string
	NodeArgs   string // canonical "k=v" lines, sorted (comparable); see Opts
}

// ValidPAT reports a syntactically valid deploy PAT.
func ValidPAT(tok []byte) bool { return vault.ValidPAT(tok) }

func validHost(s string) bool { return reDeployHost.MatchString(s) && vault.ValidDomain(s) }

// hy2Name mirrors deploy-node.sh hy2_name (B4): vault.ValidDomain (labels
// 1-63, total <= 253, no empty label, no '-' at a label edge) plus
// lowercase only, 2+ labels, a non-numeric last label (no IP literal) and
// neutral (no acme/cert/priv/key/fullchain/begin). ValidDomain's character
// set already excludes every metacharacter, quote, space and control.
func hy2Name(s string) bool {
	i := strings.LastIndexByte(s, '.')
	return i >= 0 && vault.ValidDomain(s) && strings.ToLower(s) == s && strings.Trim(s[i+1:], "0123456789") != "" && neutralName(s)
}

// neutralName mirrors deploy-node.sh neutral (case-insensitive).
func neutralName(s string) bool {
	s = strings.ToLower(s)
	for _, w := range []string{"acme", "cert", "priv", "key", "fullchain", "begin"} {
		if strings.Contains(s, w) {
			return false
		}
	}
	return true
}

// Validate returns the first offending field ("" when valid). The value is
// never echoed. The protocol fields are checked by the protocol's row of
// the closed dispatch table (protocols.go).
func (r DeployRequest) Validate() string {
	switch {
	case r.VPSID < 1 || r.VPSID > 1<<31-1:
		return "vps_id"
	case r.Mode == RenewMode:
		return r.validateRenew()
	case r.Mode == DiscoverMode: // v2.2.0
		return r.validateDiscover()
	case r.Mode == NodesMode: // v2.3.0
		return r.validateNodes(r.Opts())
	case r.NodeAction != "" || r.NodeArgs != "":
		return "mode"
	case r.Force:
		return "force"
	case r.Mode != "":
		return r.validateCleanup()
	}
	p, ok := lookupProto(r.Protocol)
	if !ok {
		return "protocol"
	}
	if f := p.validate(r); f != "" {
		return f
	}
	switch {
	case !reNodeName.MatchString(r.NodeName):
		return "node_name"
	case !slices.Contains(intent.Regions, r.Region):
		return "region"
	}
	return ""
}

// Params is the task-file form (no credential).
func (r DeployRequest) Params() map[string]string {
	p := map[string]string{"vps_id": strconv.Itoa(r.VPSID), "protocol": r.Protocol, "port": strconv.Itoa(r.Port),
		"sni": r.SNI, "dest": r.Dest, "node_name": r.NodeName, "region": r.Region, "auto_import": strconv.FormatBool(r.AutoImport)}
	if r.Mode == RenewMode {
		p["host"], p["force"] = r.Host, strconv.FormatBool(r.Force)
	}
	if r.Mode == DiscoverMode { // v2.2.0: vps_id, region, mode only
		return map[string]string{"vps_id": strconv.Itoa(r.VPSID), "region": r.Region, "mode": r.Mode}
	}
	if r.Mode == NodesMode { // v2.3.0: vps_id, mode, action, opt.<key>
		p := map[string]string{"vps_id": strconv.Itoa(r.VPSID), "mode": r.Mode, "action": r.NodeAction}
		for k, v := range r.Opts() {
			p["opt."+k] = v
		}
		return p
	}
	if r.Mode != "" {
		p["mode"] = r.Mode
	} else if r.Protocol == DeployWSTLS {
		p["host"], p["path"], p["transport"] = r.Host, r.Path, r.Transport
	}
	return p
}

// ParseDeployParams reads the task-file form back and re-validates it.
func ParseDeployParams(p map[string]string) (DeployRequest, bool) {
	id, e1 := strconv.Atoi(p["vps_id"])
	port, e2 := strconv.Atoi(p["port"])
	auto, e3 := strconv.ParseBool(p["auto_import"])
	r := DeployRequest{VPSID: id, Port: port, Protocol: p["protocol"], SNI: p["sni"], Dest: p["dest"],
		NodeName: p["node_name"], Region: p["region"], AutoImport: auto, Mode: p["mode"],
		Host: p["host"], Path: p["path"], Transport: p["transport"]}
	if r.Mode == DiscoverMode { // v2.2.0
		d := DeployRequest{VPSID: id, Region: p["region"], Mode: DiscoverMode}
		return d, e1 == nil && len(p) == 3 && d.Validate() == ""
	}
	if r.Mode == NodesMode { // v2.3.0
		opts := NodeOptions{}
		for k, v := range p {
			if o, ok := strings.CutPrefix(k, "opt."); ok {
				opts[o] = v
			} else if k != "vps_id" && k != "mode" && k != "action" {
				return DeployRequest{}, false
			}
		}
		d := NodesRequest(id, p["action"], opts)
		return d, e1 == nil && d.Validate() == ""
	}
	n := 8
	if r.Mode == RenewMode {
		f, err := strconv.ParseBool(p["force"])
		r.Force, n = f, 10
		if err != nil {
			e3 = err
		}
	}
	if r.Mode != "" {
		n++
	} else if r.Protocol == DeployWSTLS {
		n += 3
	}
	return r, e1 == nil && e2 == nil && e3 == nil && len(p) == n && r.Validate() == ""
}

// shellQuote single-quotes s for /bin/sh.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// renderCommand fills deployCommand; ok=false for an invalid request.
func renderCommand(r DeployRequest) (string, bool) {
	if r.Validate() != "" {
		return "", false
	}
	q := shellQuote
	switch r.Mode {
	case RenewMode:
		return renewCommand(r), true
	case DiscoverMode: // v2.2.0
		return discoverCommand(r), true
	case NodesMode: // v2.3.0
		return nodesCommand(r), true
	case CleanupUninstall:
		return "exec '" + RemoteScript + "' --uninstall", true
	case CleanupRemove:
		return "exec '" + RemoteScript + "' --remove " + q(r.Protocol) + " --vps-id " + q(strconv.Itoa(r.VPSID)), true
	}
	if r.Protocol == DeployWSTLS {
		return fmt.Sprintf(deployCommandWSTLS, q(r.Protocol), q(strconv.Itoa(r.Port)), q(r.Host), q(r.Path), q(r.Transport),
			q(r.NodeName), q(r.Region), q(strconv.Itoa(r.VPSID))), true
	}
	return fmt.Sprintf(deployCommand, q(r.Protocol), q(strconv.Itoa(r.Port)), q(r.SNI), q(r.Dest), q(r.NodeName), q(r.Region), q(strconv.Itoa(r.VPSID))), true
}

// SecretCaller is the deploy transport (platform.CurlJSONRPCSecret).
type SecretCaller func(ctx context.Context, url string, token, body []byte, long bool) (platform.RPCReply, error)

// DeploySpec is one deploy run.
type DeploySpec struct {
	Req    DeployRequest
	PAT    []byte // deploy PAT; cleared by Deploy before it returns
	Script []byte // packaged script content
	// Companion (v2.3.0 nodes mode): deploy-node.sh, uploaded next to the
	// main script (same staging and sha256 check) for host-method nodes.
	Companion []byte
	Call      SecretCaller
	Pull      PullSpec      // read-only pull of stage 5 (Token = persisted PAT)
	Import    func() string // auto_import write ("" ok, else a closed reason)
	Log       func(string)
	// Budget caps the whole deploy (0 = DeployBudget); Now is the clock of
	// the per-stage budget checks (nil = time.Now). Test seams.
	Budget time.Duration
	Now    func() time.Time
}

// budget tracks the remaining deploy time.
type budget struct {
	end time.Time
	now func() time.Time
}

func (b budget) left() time.Duration { return b.end.Sub(b.now()) }

// short reports that fewer than need remain, or that ctx already expired.
func (b budget) short(ctx context.Context, need time.Duration) bool {
	return ctx.Err() != nil || b.left() < need
}

// stageFail maps a failure inside an expired budget to deploy_budget.
func stageFail(ctx context.Context, stage int, reason string) DeployOutcome {
	if ctx.Err() == context.DeadlineExceeded {
		reason = ReasonBudget
	}
	return deployFail(stage, reason)
}

// pullBudget is the read-only pull budget: the remaining deploy time,
// never more than PullBudget.
func pullBudget(left time.Duration) time.Duration {
	return min(left, PullBudget)
}

// DeployOutcome is the task result of one deploy or cleanup. Data is the
// structured task result (B4): closed tokens and counts only.
type DeployOutcome struct {
	ResultCode, Reason string
	Stage              int
	Data               map[string]any
	// Cleanup is the typed model behind Data of a successful cleanup
	// (results.go); nil otherwise.
	Cleanup *CleanupResult
	Renew   *RenewResult // a successful renew (B3b); nil otherwise
}

func deployFail(stage int, reason string) DeployOutcome {
	return DeployOutcome{ResultCode: DeployFailed, Reason: reason, Stage: stage}
}

// Deploy runs the five stages. The deploy PAT is cleared on every path.
func Deploy(ctx context.Context, s DeploySpec) DeployOutcome {
	defer clear(s.PAT)
	cmd, ok := renderCommand(s.Req)
	if !ok {
		return deployFail(0, "request")
	}
	url, okURL := Endpoint(s.Pull.URL)
	switch {
	case !okURL:
		return deployFail(0, "panel_url")
	case !ValidPAT(s.PAT):
		return deployFail(0, "deploy_pat")
	case !hasInt(s.Pull.Whitelist, s.Req.VPSID):
		return deployFail(0, "vps_not_whitelisted")
	case !scriptOK(s.Script):
		return deployFail(0, "script")
	}
	b, total := s.budget()
	ctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	d := &deployer{call: s.Call, url: url, tok: s.PAT, log: s.logf, path: s.Req.remote(), done: s.Req.done()}
	steps := []struct {
		need time.Duration
		run  func() string
		done string
	}{
		{needPreflight, func() string { return d.preflight(ctx, s.Req.VPSID, s.Req.Mode == DiscoverMode) },
			"stage 1: deploy token limited to vps " + strconv.Itoa(s.Req.VPSID) + " with exec+write scope"},
		{needUpload, func() string {
			if len(s.Companion) > 0 {
				if !scriptOK(s.Companion) {
					return "script"
				}
				if r := d.uploadTo(ctx, s.Req.VPSID, RemoteScript, s.Companion); r != "" {
					return r
				}
			}
			return d.upload(ctx, s.Req.VPSID, s.Script)
		}, "stage 2: script written to the vps (sha256 verified)"},
		{needExec, func() string {
			pre := installPrefix(d.path)
			if len(s.Companion) > 0 {
				pre = installPrefix(RemoteScript) + pre
			}
			return d.exec(ctx, s.Req.VPSID, pre+cmd)
		}, s.Req.stage3()},
	}
	for i, st := range steps {
		if b.short(ctx, st.need) {
			return deployFail(i+1, ReasonBudget)
		}
		if reason := st.run(); reason != "" {
			return stageFail(ctx, i+1, reason)
		}
		s.logf(st.done)
	}
	if s.Req.Mode == DiscoverMode { // v2.2.0: stage 4 reads the discovery export with the deploy PAT
		out := s.discoverFinish(ctx, d)
		clear(s.PAT)
		return out
	}
	if s.Req.Mode == NodesMode { // v2.3.0: result, then the read-only pull (stage 5)
		clear(s.PAT)
		return s.nodesFinish(ctx, d)
	}
	clear(s.PAT)
	if s.Req.Mode == RenewMode {
		return renewDone(d.out)
	}
	if s.Req.Mode != "" {
		return s.cleanupDone(d.out)
	}
	// B4: a regenerated hysteria2 set (new certificate name, pin and auth)
	// means every client must re-import the node.
	data := DeployResult{SNIChanged: strings.Contains(d.out, "replaced by a new hysteria2")}.Data()
	if b.short(ctx, needPull) {
		return DeployOutcome{ResultCode: DeployFailed, Reason: ReasonBudget, Stage: 5, Data: data}
	}
	out := finishDeploy(ctx, s, pullBudget(b.left()))
	out.Data = data
	return out
}

func (s DeploySpec) budget() (budget, time.Duration) {
	now := s.Now
	if now == nil {
		now = time.Now
	}
	total := s.Budget
	if total <= 0 {
		total = DeployBudget
	}
	return budget{end: now().Add(total), now: now}, total
}

// finishDeploy is stage 5: read-only pull (given at most the remaining
// deploy time), validation, optional import.
func finishDeploy(ctx context.Context, s DeploySpec, left time.Duration) DeployOutcome {
	s.Pull.Budget = left
	out := Pull(ctx, s.Pull)
	if out.Reason == "pull_budget" && left < PullBudget {
		return deployFail(5, ReasonBudget) // cut short by the deploy budget
	}
	v, _ := out.State.Find(s.Req.VPSID)
	if !v.ExportFresh || v.Export == nil {
		return deployFail(5, "pull_"+firstNonEmpty(firstNonEmpty(v.Reject, v.Reason), "unknown"))
	}
	found := false
	for _, n := range v.Export.Nodes {
		found = found || (n.Name == s.Req.NodeName && n.Protocol == s.Req.Protocol && n.Region == s.Req.Region)
	}
	if !found {
		return deployFail(5, "export_node_missing")
	}
	s.logf("stage 5: export pulled and validated (read-only token)")
	if !s.Req.AutoImport {
		return DeployOutcome{ResultCode: DeployOK, Stage: 5}
	}
	if s.Import == nil {
		return deployFail(5, "import_unavailable")
	}
	if reason := s.Import(); reason != "" {
		return deployFail(5, "import_"+reason)
	}
	return DeployOutcome{ResultCode: DeployImported, Stage: 5}
}

// scriptOK: non-empty printable ASCII text within MaxScriptBytes.
func scriptOK(b []byte) bool {
	if len(b) == 0 || len(b) > MaxScriptBytes {
		return false
	}
	for _, c := range b {
		if c >= 0x7f || (c < 0x20 && c != '\n' && c != '\t') {
			return false
		}
	}
	return true
}

// ScriptSHA256 is the hex sha256 of the script.
func ScriptSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type deployer struct {
	call SecretCaller
	url  string
	tok  []byte
	next int
	log  func(string)
	out  string // stdout of the stage 3 command
	// path / done: the remote script and its success marker (B3b)
	path, done string
}

// rpc posts one JSON-RPC request and returns the checked raw result.
func (d *deployer) rpc(ctx context.Context, method string, params any, long bool) (json.RawMessage, error) {
	d.next++
	env := map[string]any{"jsonrpc": "2.0", "id": d.next, "method": method}
	if params != nil {
		env["params"] = params
	}
	body, err := json.Marshal(env)
	if err != nil {
		return nil, fail(FailParse)
	}
	rep, err := d.call(ctx, d.url, d.tok, body, long)
	if err != nil {
		return nil, fail(FailTransport)
	}
	return parseResult(rep, d.next)
}

// tool is one tools/call; out receives structuredContent.
func (d *deployer) tool(ctx context.Context, name string, args map[string]any, out any, long bool) error {
	raw, err := d.rpc(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, long)
	if err != nil {
		return err
	}
	sc, err := toolResult(raw)
	if err != nil {
		return err
	}
	if json.Unmarshal(sc, out) != nil {
		return fail(FailParse)
	}
	return nil
}

// preflight is stage 1. read (v2.3.2, discovery): stage 4 reads the result
// with fs.read, so the panel must list it and the token must hold
// nezha:server:read; checked here before anything runs on the VPS.
func (d *deployer) preflight(ctx context.Context, id int, read bool) string {
	var w whoami
	if err := d.tool(ctx, "meta.whoami", map[string]any{}, &w, false); err != nil {
		return "whoami_" + FailClass(err)
	}
	if reason := deployScope(w, id); reason != "" {
		return reason
	}
	if read && !scopeHas(w.Scopes, scopeRead) {
		return "pat_scope_insufficient"
	}
	raw, err := d.rpc(ctx, "tools/list", map[string]any{}, false)
	if err != nil {
		return "tools_list_" + FailClass(err)
	}
	var tl struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if json.Unmarshal(raw, &tl) != nil {
		return "tools_list_" + FailParse
	}
	seen := map[string]bool{}
	for _, t := range tl.Tools {
		seen[t.Name] = true
	}
	if !seen["fs.write"] || !seen["server.exec"] || (read && !seen["fs.read"]) {
		return "tools_missing"
	}
	return ""
}

// deployScope is the R4 rule: the token is limited to exactly the target
// server (empty, several or a different server fail closed) and holds both
// the exec and the write scope (panel wildcard semantics).
func deployScope(w whoami, id int) string {
	switch {
	case len(w.ServerIDs) == 0:
		return "pat_scope_unbounded"
	case len(w.ServerIDs) != 1:
		return "pat_scope_multiple_servers"
	case w.ServerIDs[0] != id:
		return "pat_scope_wrong_server"
	case !scopeHas(w.Scopes, scopeExec) || !scopeHas(w.Scopes, scopeWrite):
		return "pat_scope_insufficient"
	}
	return ""
}

// scopeHas mirrors the panel's scopeMatches (exact, nezha:*, resource:*).
func scopeHas(owned []string, want string) bool {
	for _, s := range owned {
		s = strings.TrimSpace(s)
		p, wild := strings.CutSuffix(s, ":*")
		if s == want || (wild && strings.HasPrefix(want, p+":")) {
			return true
		}
	}
	return false
}

// upload is stage 2.
func (d *deployer) upload(ctx context.Context, id int, script []byte) string {
	return d.uploadTo(ctx, id, d.path, script)
}

// uploadTo writes script to path + StageSuffix and checks the panel's sha256.
func (d *deployer) uploadTo(ctx context.Context, id int, path string, script []byte) string {
	var r struct {
		Size   int    `json:"size"`
		SHA256 string `json:"sha256"`
	}
	args := map[string]any{"server_id": id, "path": path + StageSuffix, "content": string(script), "encoding": "utf8", "mode": "0700", "create_dirs": true}
	// Read-side argv (--max-time 15): only server.exec takes the long one.
	if err := d.tool(ctx, "fs.write", args, &r, false); err != nil {
		return "fs_write_" + FailClass(err)
	}
	if r.Size != len(script) || r.SHA256 != ScriptSHA256(script) {
		// Never renamed: best-effort removal of the staging file only.
		var x execResult
		_ = d.tool(ctx, "server.exec", map[string]any{"server_id": id, "cmd": "/bin/sh",
			"args": []string{"-c", "rm -f " + shellQuote(path+StageSuffix)}, "timeout_seconds": 10}, &x, true)
		return "fs_write_" + RejectTransport
	}
	return ""
}

// StageSuffix (v1.3 S2-A): fs.write targets the staging name <path>.new in
// the same directory; only the stage 3 command renames it onto <path>
// (rename(2), atomic within one filesystem), so a renewal timer or a
// foreground run reading <path> never executes a partially rewritten file.
const StageSuffix = ".new"

// installPrefix is the fixed head of every stage 3 command: it runs only
// after the sha256 check passed and is followed by the exec template.
func installPrefix(path string) string {
	return "mv -f " + shellQuote(path+StageSuffix) + " " + shellQuote(path) + " && "
}

// execResult is the server.exec structuredContent subset.
type execResult struct {
	ExitCode int    `json:"exit_code"`
	Out      string `json:"stdout"`
	ErrOut   string `json:"stderr"`
	TimedOut bool   `json:"timed_out"`
}

// doneMarker is the script's last stdout line on success.
const doneMarker = "homenet-deploy: done"

// exec is stage 3: the constant template through /bin/sh -c.
func (d *deployer) exec(ctx context.Context, id int, cmd string) string {
	var r execResult
	args := map[string]any{"server_id": id, "cmd": "/bin/sh", "args": []string{"-c", cmd}, "timeout_seconds": execTimeout}
	if err := d.tool(ctx, "server.exec", args, &r, true); err != nil {
		return "server_exec_" + FailClass(err)
	}
	d.out = r.Out
	d.remoteLog(r.Out)
	d.remoteLog(r.ErrOut)
	switch {
	case r.TimedOut:
		return "remote_timeout"
	case r.ExitCode == 10: // v2.3.0: the script's dependency check (nothing changed)
		if m := missingDeps(r.ErrOut); m != "" {
			return "missing_dependency:" + m
		}
		return "remote_exit_10"
	case r.ExitCode != 0:
		return "remote_exit_" + strconv.Itoa(r.ExitCode)
	case !strings.Contains(r.Out, d.done):
		return "remote_incomplete"
	}
	return ""
}

// depNames is the closed set a VPS script may report as missing (v2.3.0).
var depNames = []string{"python3", "python3>=3.7", "ip", "ss", "openssl", "docker", "systemctl", "apt-get", "dpkg"}

// missingDeps reads "homenet-<x>: missing_dependency <name>..." from stderr;
// only names of depNames pass (comma-joined), anything else gives "".
func missingDeps(stderr string) string {
	for _, l := range strings.Split(stderr, "\n") {
		_, rest, ok := strings.Cut(strings.TrimSpace(l), ": missing_dependency ")
		if !ok {
			continue
		}
		var out []string
		for _, n := range strings.Fields(rest) {
			if !slices.Contains(depNames, n) || len(out) == len(depNames) {
				return ""
			}
			out = append(out, n)
		}
		return strings.Join(out, ",")
	}
	return ""
}

// remoteLog keeps the last lines of remote output; any line carrying a
// key, token or bearer marker is dropped entirely, the rest is redacted.
func (d *deployer) remoteLog(s string) {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > 8 {
		lines = lines[len(lines)-8:]
	}
	for _, l := range lines {
		low := strings.ToLower(l)
		if l == "" {
			continue
		}
		if strings.Contains(low, "private") || strings.Contains(low, "nzp_") || strings.Contains(low, "bearer") || strings.Contains(low, "key") {
			l = redact.Redacted
		}
		d.log("vps: " + redact.Line(l))
	}
}

// parseResult checks one reply (single application/json JSON-RPC document
// with the expected id) and returns its result object.
func parseResult(r platform.RPCReply, id int) (json.RawMessage, error) {
	switch {
	case isStream(r):
		return nil, fail(FailStream)
	case r.HTTPCode == 401 || r.HTTPCode == 403:
		return nil, fail(FailAuth)
	case r.HTTPCode != 200:
		return nil, fail(FailHTTP)
	case !strings.HasPrefix(strings.ToLower(r.ContentType), "application/json"):
		return nil, fail(FailParse)
	}
	var rep struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   *struct {
			Code int `json:"code"`
		} `json:"error"`
		Result json.RawMessage `json:"result"`
	}
	dec := json.NewDecoder(bytes.NewReader(r.Body))
	if err := dec.Decode(&rep); err != nil || dec.More() || rep.JSONRPC != "2.0" || string(rep.ID) != strconv.Itoa(id) {
		return nil, fail(FailParse)
	}
	switch {
	case rep.Error != nil && rep.Error.Code == -32001:
		return nil, fail(FailAuth)
	case rep.Error != nil:
		return nil, fail(FailRPC)
	case len(rep.Result) == 0 || rep.Result[0] != '{':
		return nil, fail(FailParse)
	}
	return rep.Result, nil
}

// toolResult extracts structuredContent of a tools/call result.
func toolResult(raw json.RawMessage) (json.RawMessage, error) {
	var res struct {
		IsError    bool            `json:"isError"`
		Structured json.RawMessage `json:"structuredContent"`
		Content    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	switch {
	case json.Unmarshal(raw, &res) != nil:
		return nil, fail(FailParse)
	case res.IsError && len(res.Content) == 1 && res.Content[0].Type == "text" && res.Content[0].Text == agentNotFound:
		return nil, fail(FailNotFound)
	case res.IsError:
		return nil, fail(FailTool)
	case len(res.Structured) == 0 || res.Structured[0] != '{':
		return nil, fail(FailParse)
	}
	return res.Structured, nil
}

func (s DeploySpec) logf(line string) {
	if s.Log != nil {
		s.Log(line)
	}
}
