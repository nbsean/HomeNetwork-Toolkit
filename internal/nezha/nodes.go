// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"context"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

// Docker-managed VPS nodes (v2.3.0, task_start_vps_nodes): a DeployRequest
// with Mode NodesMode runs the deploy's stages 1-3 unchanged (scope
// preflight with the one-time deploy PAT, sha256-verified upload of the
// packaged node-manager.sh to RemoteNodes + StageSuffix, one server.exec of
// a fixed template behind the staged rename):
//
//	exec '<RemoteNodes>' <action> --vps-id '<id>' [--<key> '<value>' ...]
//
// The action and every option come from a closed table (nodeActions); each
// value is validated here and shell-quoted. After the script, the router
// pulls the export with the persisted read-only PAT (stage 5, the deploy's
// pull) so the cache matches the VPS; a removed node's router copy is
// deleted by the caller (surface), never compiled or applied here.

// Nodes constants.
const (
	NodesMode = "nodes"
	NodesOK   = "VPS_NODES_OK"
	// RemoteNodes is the VPS-side path of node-manager.sh.
	RemoteNodes = "/var/lib/homenet-deploy/node-manager.sh"
	// NodesScriptRel is the packaged script below the share directory.
	NodesScriptRel = "vps/node-manager.sh"
	// StatusPath is the VPS-side status file (no credential).
	StatusPath = "/etc/homenet-export/status.v1.json"
	nodesDone  = "homenet-nodes: done"
	nodesLine  = "homenet-nodes: "
)

// NodeProtos are the protocols node-manager.sh creates.
var NodeProtos = []string{"vless-reality", "vless-ws-tls", "anytls", "hysteria2", "vmess-ws", "ss2022"}

// nodeActions: the closed option set of each action (all optional unless
// listed in nodeRequired).
var nodeActions = map[string][]string{
	"list": {}, "upgrade": {},
	"add":      {"method", "proto", "name", "region", "port", "sni", "dest", "host", "path", "transport"},
	"edit":     {"name", "port", "sni", "dest", "region", "rotate"},
	"remove":   {"name"},
	"takeover": {"name"},
	"restore":  {"name"}, "ignore": {"name"}, "archive": {"name", "confirm"}, "unarchive": {"id"},
	"front": {"port"},
}

var nodeRequired = map[string][]string{
	"add": {"proto", "name", "region"}, "edit": {"name"}, "remove": {"name"},
	"takeover": {"name"}, "restore": {"name"}, "ignore": {"name"}, "archive": {"name"}, "unarchive": {"id"},
	"front": {"port"},
}

// NodeOptions is the closed option map of a nodes request.
type NodeOptions map[string]string

// NodesRequest builds a nodes-mode request (options stored canonically).
func NodesRequest(vpsID int, action string, opts NodeOptions) DeployRequest {
	var b strings.Builder
	for _, k := range sortedKeys(opts) {
		b.WriteString(k + "=" + opts[k] + "\n")
	}
	return DeployRequest{VPSID: vpsID, Mode: NodesMode, NodeAction: action, NodeArgs: b.String()}
}

// Opts parses NodeArgs back (values never contain a newline: validated).
func (r DeployRequest) Opts() NodeOptions {
	o := NodeOptions{}
	for _, l := range strings.Split(r.NodeArgs, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			o[k] = v
		}
	}
	return o
}

// validateNodes: action in the table, only its options, each one valid.
func (r DeployRequest) validateNodes(opts NodeOptions) string {
	allowed, ok := nodeActions[r.NodeAction]
	if !ok {
		return "action"
	}
	if r.Protocol != "" || r.Port != 0 || r.SNI+r.Dest+r.NodeName+r.Region+r.Host+r.Path+r.Transport != "" || r.AutoImport || r.Force {
		return "mode"
	}
	for k := range opts {
		if !slices.Contains(allowed, k) {
			return k
		}
	}
	for _, k := range nodeRequired[r.NodeAction] {
		if opts[k] == "" {
			return k
		}
	}
	for k, v := range opts {
		if f := checkNodeOpt(k, v); f != "" {
			return f
		}
	}
	return ""
}

func checkNodeOpt(k, v string) string {
	switch k {
	case "proto":
		if !slices.Contains(NodeProtos, v) {
			return k
		}
	case "name":
		if !reNodeName.MatchString(v) {
			return k
		}
	case "region":
		if !slices.Contains(intent.Regions, v) {
			return k
		}
	case "port":
		p, err := strconv.Atoi(v)
		if err != nil || strconv.Itoa(p) != v || !deployPortOK(p) {
			return k
		}
	case "sni", "host":
		if !hy2Name(v) {
			return k
		}
	case "dest":
		host, port, cut := strings.Cut(v, ":")
		dp, err := strconv.Atoi(port)
		if !cut || !validHost(host) || err != nil || dp < 1 || dp > 65535 || strconv.Itoa(dp) != port {
			return k
		}
	case "path":
		if !reWSPathNode.MatchString(v) || strings.Contains(v, "//") || strings.Contains(v, "..") || !neutralName(v) {
			return k
		}
	case "transport":
		if v != "ws" && v != "xhttp" {
			return k
		}
	case "rotate":
		if v != "yes" {
			return k
		}
	case "method":
		if v != "docker" && v != "host" {
			return k
		}
	case "confirm", "id": // v4.0.0: archive preview / archive id
		if !reArchiveRef.MatchString(v) {
			return k
		}
	default:
		return k
	}
	return ""
}

var reWSPathNode = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,63}$`)

var reArchiveRef = regexp.MustCompile(`^a[0-9a-f]{12}$`)

// nodesCommand renders the fixed template; options in sorted key order.
func nodesCommand(r DeployRequest) string {
	c := "exec '" + RemoteNodes + "' " + r.NodeAction + " --vps-id " + shellQuote(strconv.Itoa(r.VPSID))
	opts := r.Opts()
	for _, k := range sortedKeys(opts) {
		c += " --" + k + " " + shellQuote(opts[k])
	}
	return c
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// NodesResult is the closed task result: the script's events without values.
type NodesResult struct {
	Action   string
	Events   []string // node / removed / takeover / restored / firewall / front lines, tokens only
	Exported int
	Hints    []string // cloud firewall ports to open (port/proto)
	// Notices (v2.3.0): "reality_target_cdn <node> <cdn>" (hint only)
	Notices []string
}

// Data is the structured task result.
func (r NodesResult) Data() map[string]any {
	ev, h := r.Events, r.Hints
	if ev == nil {
		ev = []string{}
	}
	if h == nil {
		h = []string{}
	}
	nt := r.Notices
	if nt == nil {
		nt = []string{}
	}
	return map[string]any{"action": r.Action, "events": ev, "exported": r.Exported, "cloud_firewall_hint": h, "notices": nt}
}

var reEventTok = regexp.MustCompile(`^[a-z0-9_./:=>-]{1,40}$`)

// parseNodesOut keeps only "homenet-nodes:" lines whose every token is a
// closed-alphabet word (names, numbers, protocols, states); anything else is
// dropped, so no free text from the VPS reaches the router's result.
func parseNodesOut(action, out string) NodesResult {
	res := NodesResult{Action: action}
	for _, l := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(l), nodesLine)
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 || len(f) > 8 {
			continue
		}
		clean := true
		for _, t := range f {
			clean = clean && reEventTok.MatchString(t)
		}
		if !clean {
			continue
		}
		switch f[0] {
		case "exported":
			if len(f) == 2 {
				res.Exported, _ = strconv.Atoi(f[1])
			}
		case "hint":
			if len(f) == 4 && f[1] == "reality_target_cdn" {
				res.Notices = append(res.Notices, strings.Join(f[1:], " "))
			}
		case "cloud_firewall_hint":
			if len(f) == 2 {
				res.Hints = append(res.Hints, f[1])
			}
		case "node", "removed", "takeover", "restored", "firewall", "front", "front_port", "docker", "group", "host", "installing", "upgrade_summary":
			res.Events = append(res.Events, strings.Join(f, " "))
		}
	}
	return res
}

// RemovedNames are the nodes a remove deleted or disabled on the VPS (a
// third-party remove disables the whole group): the "removed <name>" events.
func (r NodesResult) RemovedNames() []string {
	var out []string
	for _, e := range r.Events {
		if f := strings.Fields(e); len(f) == 2 && f[0] == "removed" && reNodeName.MatchString(f[1]) {
			out = append(out, f[1])
		}
	}
	return out
}

// nodesFinish: the script's events, then the read-only pull of the export so
// the router cache matches the VPS. An export that no longer exists (the
// last node removed) is not a failure: the pull keeps the old cache, which
// the caller trims (RemovedName).
func (s DeploySpec) nodesFinish(ctx context.Context, d *deployer) DeployOutcome {
	res := parseNodesOut(s.Req.NodeAction, d.out)
	out := DeployOutcome{ResultCode: NodesOK, Stage: 3, Data: res.Data()}
	if s.Pull.Call == nil || s.Req.NodeAction == "install-docker" || s.Req.NodeAction == "front" {
		return out
	}
	s.Pull.Budget = PullBudget
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < PullBudget {
		s.Pull.Budget = time.Until(dl) - 2*time.Second
	}
	out.Data["router_synced"] = false // v2.3.2: the VPS did it; whether the router has re-read the result
	if s.Pull.Budget > 0 {
		p := Pull(ctx, s.Pull)
		if v, ok := p.State.Find(s.Req.VPSID); ok && v.ExportFresh {
			out.Stage = 5
			out.Data["router_synced"] = true
			s.logf("stage 5: export pulled and validated (read-only token)")
		}
	}
	return out
}
