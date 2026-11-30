package surface

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/task"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// task_start_vps_deploy (T-C V2-5, admin group only). This rpcd entry file
// must not import txn. It validates the closed, typed parameter whitelist,
// requires the VPS to be in intent.nezha.vps_whitelist, and starts the
// vps_deploy task. The one-time deploy_pat is read as raw bytes from stdin
// (never decoded into a Go string), handed to the runner only through an
// anonymous pipe (task.StartSpec.Secret, fd 4) and overwritten with clear();
// it never reaches the task file, argv, the environment, a log or a reply.
// The runner is taskrun_nezha_deploy.go.

const vpsDeployMethod = "task_start_vps_deploy"

var vpsDeployParams = map[string]paramSpec{
	"vps_id": {kindInt, true}, "protocol": {kindString, true}, "port": {kindInt, true},
	"sni": {kindString, true}, "dest": {kindString, true}, "node_name": {kindString, true},
	"region": {kindString, true}, "auto_import": {kindBool, false}, "deploy_pat": {kindString, true},
}

func vpsDeploySignatures() map[string]any {
	return map[string]any{vpsDeployMethod: map[string]any{
		"vps_id": 0, "protocol": "string", "port": 0, "sni": "string", "dest": "string",
		"node_name": "string", "region": "string", "auto_import": true, "deploy_pat": "string"}}
}

func callVPSDeploy() int {
	raw, _ := io.ReadAll(io.LimitReader(os.Stdin, maxCfgInput+1))
	defer clear(raw)
	if len(raw) > maxCfgInput {
		drainStdin()
		return emitBusiness(vpsDeployMethod, codeInvalidParam, "invalid parameters")
	}
	req, pat, field, ok := parseVPSDeploy(raw)
	defer clear(pat)
	switch {
	case !ok:
		return emitBusiness(vpsDeployMethod, codeInvalidParam, "invalid parameters")
	case field != "":
		return emitVPSValidation(field, vault.CodePattern)
	}
	if field := vpsDeployWhitelisted(req.VPSID); field != "" {
		return emitVPSValidation(field, vault.CodeEnum)
	}
	if vpsDeployPendingTx() {
		return emitBusiness(vpsDeployMethod, codePendingTx, "an unfinished transaction exists; only task_start_rollback is allowed")
	}
	exe, err := os.Executable()
	if err != nil {
		return emitBusiness(vpsDeployMethod, codeInternal, "cannot resolve own executable")
	}
	rec, err := task.Start(task.StartSpec{Dir: platform.TaskRunDir(), Action: "vps_deploy", Params: req.Params(),
		Exe: exe, Env: os.Environ(), Secret: pat})
	switch {
	case errors.Is(err, task.ErrBusy):
		return emitBusiness(vpsDeployMethod, codeBusy, "another task is active")
	case err != nil:
		return emitBusiness(vpsDeployMethod, codeInternal, "task start failed")
	}
	return writeJSON(map[string]any{
		"ok": true, "schema_version": policy.SchemaVersion, "method": vpsDeployMethod,
		"task_id": rec.TaskID, "action": "vps_deploy", "state": string(rec.State), "accepted_at": rec.AcceptedAt,
	})
}

// parseVPSDeploy applies the typed whitelist. ok=false is E_INVALID_PARAM
// (shape, unknown key, wrong type, non-string session); field names the
// first value that fails validation (E_VALIDATION, never echoed). The PAT
// is returned as a fresh byte slice copied out of the raw JSON string.
func parseVPSDeploy(raw []byte) (nezha.DeployRequest, []byte, string, bool) {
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
	for k, v := range vals {
		if ps, known := vpsDeployParams[k]; !known || !kindOK(ps.kind, v) {
			return nezha.DeployRequest{}, nil, "", false
		}
	}
	for k, ps := range vpsDeployParams {
		if _, has := vals[k]; ps.required && !has {
			return nezha.DeployRequest{}, nil, "", false
		}
	}
	str := func(k string) string { s, _ := vals[k].(string); return s }
	num := func(k string) int {
		n, err := strconv.Atoi(vals[k].(json.Number).String())
		if err != nil {
			return -1
		}
		return n
	}
	auto, _ := vals["auto_import"].(bool)
	req := nezha.DeployRequest{VPSID: num("vps_id"), Port: num("port"), Protocol: str("protocol"), SNI: str("sni"),
		Dest: str("dest"), NodeName: str("node_name"), Region: str("region"), AutoImport: auto}
	if f := req.Validate(); f != "" {
		return req, nil, f, true
	}
	pat := append([]byte(nil), patRaw[1:len(patRaw)-1]...)
	if !nezha.ValidPAT(pat) {
		clear(pat)
		return req, nil, "deploy_pat", true
	}
	return req, pat, "", true
}

const codePendingTx = "E_PENDING_TX"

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
	case !hasInt(sec.Whitelist, id):
		return "vps_id"
	}
	return ""
}

// emitVPSValidation is the closed E_VALIDATION envelope (path + code only).
func emitVPSValidation(path, code string) int {
	return writeJSON(map[string]any{
		"ok": false, "schema_version": policy.SchemaVersion, "method": vpsDeployMethod,
		"error": codeValidation, "code": codeValidation, "errors": []vault.FieldError{{Path: path, Code: code}},
	})
}
