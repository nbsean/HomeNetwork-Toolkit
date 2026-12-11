package surface

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/task"
)

// VPS task runner (__task-run process): cleanup / renew / discover / nodes.
// This file must not import txn: it talks to the panel through curl only,
// writes the Nezha LKG cache and, where the path needs it, the nezha_import sequence
// (secrets.yaml first, then intent.json, under .cfg.lock). It never
// compiles, syncs or applies. The one-time deploy PAT arrives on
// task.SecretFD and is cleared by nezha.Deploy on every path.

// deployCaller is the production deploy transport.
var deployCaller nezha.SecretCaller = platform.CurlJSONRPCSecret

// vpsDeployAction builds the closure; pat is owned (and cleared) by it.
func vpsDeployAction(params map[string]string, pat []byte) (task.Action, bool) {
	req, ok := nezha.ParseDeployParams(params)
	if !ok || pat == nil {
		clear(pat)
		return nil, false
	}
	action := vpsActionOf(req.Mode)
	var verb, failed string
	if action == "" { // v3.0.0: retired one-click deploy / unknown mode
		clear(pat)
		return nil, false
	}
	switch action {
	case "vps_renew": // B3b: its own lock only (a deploy or CLI deploy may run beside it)
		verb, action, failed = "renew", "vps_renew", "VPS_RENEW_FAILED"
	case "vps_discover": // v2.2.0: its own lock only (reads; writes one export file)
		verb, action, failed = "discover", "vps_discover", "VPS_DISCOVER_FAILED"
	case "vps_nodes": // v2.3.0
		verb, action, failed = "nodes", "vps_nodes", "VPS_NODES_FAILED"
	}
	return func(ctx context.Context, log io.Writer) task.Result {
		defer clear(pat)
		// B1: the action's own lock (rpcd_task_action_lock.go), besides task.lock.
		lk, err := lockAction(action)
		if err != nil {
			fmt.Fprintf(log, "[homenet][ERR] vps %s: another %s is running\n", verb, verb)
			return task.Result{ExitCode: 1, ResultCode: failed, Reason: reasonActionBusy}
		}
		defer lk.Close()
		out := runVPSDeploy(ctx, req, pat, func(s string) { fmt.Fprintln(log, "[homenet] vps "+verb+": "+s) })
		code := 0
		if out.ResultCode == nezha.DeployFailed {
			code = 1
			fmt.Fprintf(log, "[homenet][ERR] vps %s: stage %d failed (%s)\n", verb, out.Stage, out.Reason)
			out.ResultCode = failed
		} else if names := removedOf(out); len(names) > 0 && out.ResultCode == nezha.NodesOK {
			// v2.3.0: nodes deleted or disabled on the VPS leave the router too
			// (vault + intent, same lock and write order; check-and-apply still needed)
			res := map[string]any{}
			for _, n := range names {
				res[n] = removeRouterNode(req.VPSID, n)
			}
			out.Data["router_nodes_removed"] = res
		} else if out.Renew != nil {
			host := out.Renew.Host
			if host == "" {
				host = req.Host
			}
			out.Renew.MatchPins(renewPins(req.VPSID, host))
			out.Data = out.Renew.Data()
		}
		return task.Result{ExitCode: code, ResultCode: out.ResultCode, Reason: out.Reason, Data: out.Data}
	}, true
}

// renewPins returns the ca_sha256 pins of the router's imported
// vless-ws-tls nodes of vps id served by host (B3b fingerprint_match).
func renewPins(id int, host string) []string {
	ids := renewNodes(id, host)
	l := readCfgView().Loaded
	st, code := loadVault(cfgDir())
	if len(ids) == 0 || !l.Valid || code != "" {
		return nil
	}
	var pins []string
	nodes, _ := l.Doc["self_nodes"].([]any)
	for _, x := range nodes {
		m, _ := x.(map[string]any)
		ref, _ := m["node_ref"].(string)
		nid, _ := m["id"].(string)
		if c, ok := st.Cred(ref); ok && c.Fields["ca_sha256"] != "" && slices.Contains(ids, nid) {
			pins = append(pins, c.Fields["ca_sha256"])
		}
	}
	return pins
}

// runVPSDeploy resolves the persisted read-only configuration and the
// packaged script, then runs the state machine (shared with the CLI).
func runVPSDeploy(ctx context.Context, req nezha.DeployRequest, pat []byte, logf func(string)) nezha.DeployOutcome {
	etc := platform.EtcDir()
	cfg, err := nezha.LoadConfig(etc)
	if err != nil {
		clear(pat)
		return nezha.DeployOutcome{ResultCode: nezha.DeployFailed, Reason: "not_configured"}
	}
	script, err := platform.ReadRegularFile(filepath.Join(platform.ShareDir(), filepath.FromSlash(req.ScriptPath())), nezha.MaxScriptBytes)
	if err != nil {
		clear(pat)
		return nezha.DeployOutcome{ResultCode: nezha.DeployFailed, Reason: "script_missing"}
	}
	out := nezha.Deploy(ctx, nezha.DeploySpec{
		ListStage: func(stage int) { task.BeginListStage(ctx, stage) },
		Req:       req, PAT: pat, Script: script, Call: deployCaller, Log: logf,
		Pull: nezha.PullSpec{Etc: etc, URL: cfg.URL, Token: cfg.Token, Whitelist: cfg.Whitelist, Tools: cfg.Tools,
			Call: nezhaCaller, Log: logf},
	})
	cfg.Token = ""
	return out
}

// removedOf reads the removed node names of a nodes-mode result.
func removedOf(out nezha.DeployOutcome) []string {
	ev, _ := out.Data["events"].([]string)
	return nezha.NodesResult{Events: ev}.RemovedNames()
}
