package surface

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/task"
)

// vps_deploy runner (__task-run process, T-C V2-5). This file must not
// import txn: the deploy talks to the panel through curl only, writes the
// Nezha LKG cache and, with auto_import, the nezha_import write sequence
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
	verb, action, failed := "deploy", "vps_deploy", nezha.DeployFailed
	switch vpsActionOf(req.Mode) {
	case "vps_renew": // B3b: its own lock only (a deploy or CLI deploy may run beside it)
		verb, action, failed = "renew", "vps_renew", "VPS_RENEW_FAILED"
	case "vps_cleanup":
		verb, action, failed = "cleanup", "vps_cleanup", "VPS_CLEANUP_FAILED"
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
		if action == "vps_cleanup" { // B2: never beside a foreground CLI deploy
			dl, err := lockAction("vps_deploy")
			if err != nil {
				fmt.Fprintln(log, "[homenet][ERR] vps cleanup: a deploy is running")
				return task.Result{ExitCode: 1, ResultCode: failed, Reason: reasonActionBusy}
			}
			defer dl.Close()
		}
		out := runVPSDeploy(ctx, req, pat, func(s string) { fmt.Fprintln(log, "[homenet] vps "+verb+": "+s) })
		code := 0
		if out.ResultCode == nezha.DeployFailed {
			code = 1
			fmt.Fprintf(log, "[homenet][ERR] vps %s: stage %d failed (%s)\n", verb, out.Stage, out.Reason)
			out.ResultCode = failed
		} else if out.Cleanup != nil {
			// B4: router-side imported nodes are never deleted; count them.
			n := routerNodesLeft(req.VPSID, req.Protocol) // "" for uninstall: every node
			out.Cleanup.RouterNodesLeft = &n
			if n > 0 {
				out.Cleanup.Hint = "delete_router_nodes_in_luci"
			}
			out.Data = out.Cleanup.Data()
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

// routerNodesLeft counts the intent self_nodes imported from this VPS (ids
// derived from the cached export's node names). With protocol set (B1
// carry-over: `--remove <protocol>`) only the cached export nodes of that
// protocol count; "" (uninstall) counts every node of the VPS.
func routerNodesLeft(id int, protocol string) int {
	st, _ := nezha.LoadState(platform.EtcDir())
	v, _ := st.Find(id)
	l := readCfgView().Loaded
	if v.Export == nil || !l.Valid {
		return 0
	}
	return countRouterNodes(l.Doc, id, v.Export.Nodes, protocol)
}

// countRouterNodes is the pure count of routerNodesLeft.
func countRouterNodes(doc map[string]any, id int, export []nezha.NodeMeta, protocol string) int {
	n := 0
	nodes, _ := doc["self_nodes"].([]any)
	for _, x := range nodes {
		m, _ := x.(map[string]any)
		for _, e := range export {
			if (protocol == "" || e.Protocol == protocol) && m["id"] == nezha.NodeID(id, e.Name) {
				n++
			}
		}
	}
	return n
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

// needsDeployCompanion reports whether this request must carry the packaged
// deploy-node.sh next to the node manager: only removing a legacy one-click host
// node makes node-manager.sh run that script. Every other node action (list, add,
// edit, takeover, restore, front, upgrade) uses the node manager alone, so the
// ~49 KiB companion is not read or uploaded for them.
const deployCompanionNodeAction = "remove"

func needsDeployCompanion(req nezha.DeployRequest) bool {
	return req.Mode == nezha.NodesMode && req.NodeAction == deployCompanionNodeAction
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
	var companion []byte
	if needsDeployCompanion(req) {
		companion, err = platform.ReadRegularFile(filepath.Join(platform.ShareDir(), filepath.FromSlash(nezha.ScriptRel)), nezha.MaxScriptBytes)
		if err != nil {
			clear(pat)
			// distinct from script_missing: the node manager itself is fine, only the
			// legacy deploy script that removing an old one-click node needs is absent
			return nezha.DeployOutcome{ResultCode: nezha.DeployFailed, Reason: "companion_missing"}
		}
	}
	out := nezha.Deploy(ctx, nezha.DeploySpec{
		Req: req, PAT: pat, Script: script, Companion: companion, Call: deployCaller, Log: logf,
		Pull: nezha.PullSpec{Etc: etc, URL: cfg.URL, Token: cfg.Token, Whitelist: cfg.Whitelist, Tools: cfg.Tools,
			Call: nezhaCaller, Log: logf},
		Import: func() string { return deployImport(req.VPSID, req.NodeName) },
	})
	cfg.Token = ""
	return out
}

// deployImport is nezha_import for the deployed node (same lock, same
// secrets-then-intent write order and rollback).
func deployImport(id int, node string) string {
	res := runNezhaImport(map[string]any{"vps_id": json.Number(strconv.Itoa(id)), "nodes": []any{node}})
	if res["ok"] == false {
		code, _ := res["code"].(string)
		return code
	}
	return ""
}

// removedOf reads the removed node names of a nodes-mode result.
func removedOf(out nezha.DeployOutcome) []string {
	ev, _ := out.Data["events"].([]string)
	return nezha.NodesResult{Events: ev}.RemovedNames()
}
