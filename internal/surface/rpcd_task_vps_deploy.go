package surface

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/task"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// task_start_vps_cleanup (B4,
// Contract v2), admin group only. This rpcd entry file must not import txn.
// It validates the closed, typed parameter whitelist, requires the VPS to
// be in intent.nezha.vps_whitelist, and starts the vps_cleanup task. The one-time deploy_pat is read as raw bytes from stdin
// (never decoded into a Go string), handed to the runner only through an
// anonymous pipe (task.StartSpec.Secret, fd 4) and overwritten with clear();
// it never reaches the task file, argv, the environment, a log or a reply.
// The runner is taskrun_nezha_deploy.go.
//
// task_start_vps_cleanup params: vps_id, mode ("remove" | "uninstall"),
// protocol (required for remove, rejected for uninstall), confirm,
// deploy_pat. confirm is the typed confirmation: a string exactly equal to
// the decimal form of vps_id (strconv.Itoa: "7"; no whitespace, sign or
// leading zero); missing or different is E_CONFIRM. An unwhitelisted
// vps_id is E_NOT_FOUND. The VPS script never touches the firewall;
// nothing is applied and router-side nodes are kept (router_nodes_left).

const (
	vpsCleanupMethod  = "task_start_vps_cleanup"
	vpsRenewMethod    = "task_start_acme_renew"
	vpsDiscoverMethod = "task_start_vps_discover" // v2.2.0
	vpsNodesMethod    = "task_start_vps_nodes"    // v2.3.0
	codeConfirm       = "E_CONFIRM"
)

var vpsCleanupParams = map[string]paramSpec{
	"vps_id": {kindInt, true}, "mode": {kindString, true}, "protocol": {kindString, false},
	"confirm": {kindString, false}, "deploy_pat": {kindString, true},
}

// vpsRenewParams (v1.3 B3b, task_start_acme_renew, admin): vps_id
// (whitelisted, else E_NOT_FOUND), host (optional: the issued host by
// default; hy2_name rule and a vless-ws-tls host of that VPS's cached
// export, else E_VALIDATION host), force (renew --force, operator-only:
// CA rate limit), deploy_pat. No confirm: a renewal is non-destructive
// (the VPS keeps the old pair unless the new one is complete).
// vpsDiscoverParams (v2.2.0, task_start_vps_discover, admin): vps_id
// (whitelisted, else E_NOT_FOUND), region (every discovered node's region),
// deploy_pat (one-time: the discovery needs fs.write + server.exec).
var vpsDiscoverParams = map[string]paramSpec{
	"vps_id": {kindInt, true}, "region": {kindString, true}, "deploy_pat": {kindString, true},
}

// vpsNodesParams (v2.3.0, task_start_vps_nodes, admin): vps_id (whitelisted),
// action (node-manager action), options (object of string values, the closed
// per-action set of nezha.nodeActions), deploy_pat.
var vpsNodesParams = map[string]paramSpec{
	"vps_id": {kindInt, true}, "action": {kindString, true}, "options": {kindObject, false}, "deploy_pat": {kindString, true},
}

var vpsRenewParams = map[string]paramSpec{
	"vps_id": {kindInt, true}, "host": {kindString, false}, "force": {kindBool, false}, "deploy_pat": {kindString, true},
}

func vpsDeploySignatures() map[string]any {
	return map[string]any{
		vpsCleanupMethod:  map[string]any{"vps_id": 0, "mode": "string", "protocol": "string", "confirm": "string", "deploy_pat": "string"},
		vpsRenewMethod:    map[string]any{"vps_id": 0, "host": "string", "force": true, "deploy_pat": "string"},                 // B3b
		vpsDiscoverMethod: map[string]any{"vps_id": 0, "region": "string", "deploy_pat": "string"},                              // v2.2.0
		vpsNodesMethod:    map[string]any{"vps_id": 0, "action": "string", "options": map[string]any{}, "deploy_pat": "string"}} // v2.3.0
}

// callVPSTask is the shared rpcd entry of the VPS task methods.
func callVPSTask(method string) int {
	raw, _ := io.ReadAll(io.LimitReader(os.Stdin, maxCfgInput+1))
	defer clear(raw)
	if len(raw) > maxCfgInput {
		drainStdin()
		return emitBusiness(method, codeInvalidParam, "invalid_params")
	}
	req, pat, field, ok := parseVPSTask(method, raw)
	defer clear(pat)
	switch {
	case !ok:
		return emitBusiness(method, codeInvalidParam, "invalid_params")
	case field == codeConfirm:
		return emitBusiness(method, codeConfirm, "confirm_mismatch")
	case field != "":
		return emitVPSFieldError(method, field, vault.CodePattern)
	}
	if field := vpsDeployWhitelisted(req.VPSID); field == "vps_id" && req.Mode != "" {
		return emitBusiness(method, codeNotFound, "vps_not_whitelisted")
	} else if field != "" {
		return emitVPSFieldError(method, field, vault.CodeEnum)
	}
	if req.Mode == nezha.RenewMode && req.Host != "" && len(renewNodes(req.VPSID, req.Host)) == 0 {
		return emitVPSFieldError(method, "host", vault.CodeEnum)
	}
	if vpsDeployPendingTx() {
		return emitBusiness(method, codePendingTx, "pending_tx")
	}
	exe, err := os.Executable()
	if err != nil {
		return emitBusiness(method, codeInternal, "self_exe_unresolved")
	}
	action := vpsActionOf(req.Mode)
	rec, err := task.Start(task.StartSpec{Dir: platform.TaskRunDir(), Action: action, Params: req.Params(),
		Exe: exe, Env: os.Environ(), Secret: pat})
	switch {
	case errors.Is(err, task.ErrBusy):
		return emitBusiness(method, codeBusy, "task_busy")
	case err != nil:
		return emitBusiness(method, codeInternal, "task_start_failed")
	}
	return writeJSON(map[string]any{
		"ok": true, "schema_version": policy.SchemaVersion, "method": method,
		"task_id": rec.TaskID, "action": action, "state": string(rec.State), "accepted_at": rec.AcceptedAt,
	})
}

// parseVPSTask applies the typed whitelist of method. ok=false is
// E_INVALID_PARAM (shape, unknown key, wrong type, non-string session);
// field names the first value that fails validation (E_VALIDATION, never
// echoed) or is codeConfirm. The PAT is returned as a fresh byte slice
// copied out of the raw JSON string.
func parseVPSTask(method string, raw []byte) (nezha.DeployRequest, []byte, string, bool) {
	var top map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	if err := dec.Decode(&top); err != nil || top == nil || dec.More() {
		return nezha.DeployRequest{}, nil, "", false
	}
	patRaw := top["deploy_pat"]
	delete(top, "deploy_pat")
	defer clear(patRaw)
	vals := map[string]any{}
	for k, v := range top {
		x, err := intent.DecodeJSON(v)
		if err != nil {
			return nezha.DeployRequest{}, nil, "", false
		}
		vals[k] = x
	}
	if s, has := vals[rpcSessionKey]; has {
		if _, isStr := s.(string); !isStr {
			return nezha.DeployRequest{}, nil, "", false
		}
		delete(vals, rpcSessionKey)
	}
	if len(patRaw) < 2 || patRaw[0] != '"' || patRaw[len(patRaw)-1] != '"' {
		return nezha.DeployRequest{}, nil, "", false
	}
	vals["deploy_pat"] = ""
	spec := vpsCleanupParams
	switch method {
	case vpsRenewMethod:
		spec = vpsRenewParams
	case vpsDiscoverMethod: // v2.2.0
		spec = vpsDiscoverParams
	case vpsNodesMethod: // v2.3.0
		spec = vpsNodesParams
	}
	for k, v := range vals {
		if ps, known := spec[k]; !known || !kindOK(ps.kind, v) {
			return nezha.DeployRequest{}, nil, "", false
		}
	}
	for k, ps := range spec {
		if _, has := vals[k]; ps.required && !has {
			return nezha.DeployRequest{}, nil, "", false
		}
	}
	str := func(k string) string { s, _ := vals[k].(string); return s }
	num := func(k string) int {
		n, _ := vals[k].(json.Number)
		i, err := strconv.Atoi(n.String())
		if err != nil {
			return -1
		}
		return i
	}
	req := nezha.DeployRequest{}
	if method == vpsCleanupMethod {
		// v3.0.0: this entry only runs the two cleanup modes. renew / discover /
		// nodes are valid modes elsewhere, but a cleanup request carrying them
		// (or an unknown mode) must never be dispatched as another action.
		mode := str("mode")
		if mode != nezha.CleanupRemove && mode != nezha.CleanupUninstall {
			return nezha.DeployRequest{VPSID: num("vps_id")}, nil, "mode", true
		}
		req = nezha.DeployRequest{VPSID: num("vps_id"), Protocol: str("protocol"), Mode: mode}
	} else if method == vpsRenewMethod {
		force, _ := vals["force"].(bool)
		req = nezha.DeployRequest{VPSID: num("vps_id"), Mode: nezha.RenewMode, Host: str("host"), Force: force}
	} else if method == vpsDiscoverMethod {
		req = nezha.DeployRequest{VPSID: num("vps_id"), Mode: nezha.DiscoverMode, Region: str("region")}
	} else if method == vpsNodesMethod { // v2.3.0: every option value must be a string
		opts := nezha.NodeOptions{}
		raw, _ := vals["options"].(map[string]any)
		for k, v := range raw {
			s, isStr := v.(string)
			if !isStr || strings.ContainsAny(s, "\n\r=") || strings.ContainsAny(k, "\n\r=") {
				return nezha.DeployRequest{}, nil, "", false
			}
			opts[k] = s
		}
		req = nezha.NodesRequest(num("vps_id"), str("action"), opts)
	} else {
		return nezha.DeployRequest{}, nil, "", false
	}
	if vpsActionOf(req.Mode) == "" { // v3.0.0: retired / unknown modes never run
		return req, nil, "mode", true
	}
	if f := req.Validate(); f != "" {
		return req, nil, f, true
	}
	pat := append([]byte(nil), patRaw[1:len(patRaw)-1]...)
	if !nezha.ValidPAT(pat) {
		clear(pat)
		return req, nil, "deploy_pat", true
	}
	if method == vpsCleanupMethod && str("confirm") != strconv.Itoa(req.VPSID) {
		clear(pat)
		return req, nil, codeConfirm, true
	}
	return req, pat, "", true
}

const codePendingTx = "E_PENDING_TX"

// vpsActionOf is the task action (and action lock) of a request mode, or "" for
// a mode this build does not run: the v3.0.0 retired one-click deploy mode is
// the empty string, so it can never be routed to a cleanup action by accident.
func vpsActionOf(mode string) string {
	switch mode {
	case nezha.RenewMode:
		return "vps_renew"
	case nezha.DiscoverMode: // v2.2.0
		return "vps_discover"
	case nezha.NodesMode: // v2.3.0
		return "vps_nodes"
	case nezha.CleanupRemove, nezha.CleanupUninstall:
		return "vps_cleanup"
	}
	return ""
}

// renewNodes returns the router node ids (intent self_nodes ids) of the
// vless-ws-tls nodes of vps id's cached export served by host ("" = every
// one); an empty, non-nil slice when the export has such a node but the
// router imported none. nil = no such export node.
func renewNodes(id int, host string) []string {
	exp, reject, err := nezha.ReadExport(cfgDir(), id)
	if err != nil || reject != "" {
		return nil
	}
	var ids []string
	for _, n := range exp.Nodes {
		if n.Fields["protocol"] == nezha.DeployWSTLS && (host == "" || n.Fields["host"] == host) {
			ids = append(ids, nezha.NodeID(id, n.Name))
		}
	}
	return ids
}

// vpsDeployPendingTx is the unfinished-transaction gate shared by the rpcd
// and CLI deploy entries (same files as the task_start_* gate).
func vpsDeployPendingTx() bool {
	cfg := platform.LoadPaths()
	return exists(cfg.TXState) || exists(cfg.Pending)
}

// vpsDeployWhitelisted reads (never writes) the intent: nezha must be
// configured and vps_id whitelisted.
func vpsDeployWhitelisted(id int) string {
	v := readCfgView()
	if v.Code != "" || !v.Loaded.Present || !v.Loaded.Valid {
		return "intent"
	}
	sec := nezha.SectionOf(v.Loaded.Doc)
	switch {
	case !sec.Enabled || sec.PanelRef == "" || sec.PATRef == "":
		return "nezha"
	case !slices.Contains(sec.Whitelist, id):
		return "vps_id"
	}
	return ""
}

// emitVPSValidation is the closed E_VALIDATION envelope (path + code only).
func emitVPSValidation(path, code string) int {
	return emitVPSFieldError(vpsCleanupMethod, path, code)
}

func emitVPSFieldError(method, path, code string) int {
	return writeJSON(map[string]any{
		"ok": false, "schema_version": policy.SchemaVersion, "method": method,
		"code": codeValidation, "errors": []vault.FieldError{{Path: path, Code: code}},
	})
}
