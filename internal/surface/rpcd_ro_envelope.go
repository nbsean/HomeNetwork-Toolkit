// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"encoding/json"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// §20 (v1.4.0 A1): every rpcd reply that carries "ok" also carries an
// additive "envelope" with ASCII machine codes, derived from the finished
// body inside writeJSON so it can never disagree with it. Every legacy key
// and value is left exactly as it was (contract stays 2; clients opt in via
// capabilities.envelope_v3). Shape (contracts/envelope.schema.json):
//
//	{"v":1,"ok":bool,"code":"ok"|"E_*","detail_code"?,"path"?,"data"?:{"states":{...}}}
//
// detail_code / path appear only on failures; data.states only on status
// and audit, and only when every state value maps (an unknown display
// value drops data entirely; clients then use the legacy fields).
const envelopeVersion = 1

func envelopeOf(body map[string]any) map[string]any {
	b, err := json.Marshal(body)
	if err != nil {
		return nil
	}
	var d map[string]any // decoded copy: []vault.FieldError and []any look alike
	if json.Unmarshal(b, &d) != nil {
		return nil
	}
	ok, _ := d["ok"].(bool)
	env := map[string]any{"v": envelopeVersion, "ok": ok, "code": "ok"}
	if !ok {
		code, _ := d["code"].(string)
		if code == "" {
			code, _ = d["error"].(string)
		}
		env["code"] = code
		dc := ""
		if s, has := d["detail"].(string); has {
			dc = detailCode(s)
		}
		if dc == "" {
			if s, has := d["reason"].(string); has {
				dc = detailCode(s)
			}
		}
		if errs, _ := d["errors"].([]any); len(errs) > 0 {
			if e0, _ := errs[0].(map[string]any); e0 != nil {
				if p, _ := e0["path"].(string); p != "" {
					env["path"] = p
				}
				if c, _ := e0["code"].(string); dc == "" && vaultFieldCode(c) {
					dc = c
				}
			}
		}
		if dc != "" {
			env["detail_code"] = dc
		}
		return env
	}
	method, _ := d["method"].(string)
	if st := envelopeStates(method, d); st != nil {
		env["data"] = map[string]any{"states": st}
	}
	return env
}

// vaultFieldCode accepts exactly the closed vault field-error code set
// (contracts/envelope.schema.json $defs/detail_code lists the same codes).
func vaultFieldCode(s string) bool {
	switch s {
	case vault.CodeConflict, vault.CodeCount, vault.CodeDuplicate, vault.CodeEnum, vault.CodePattern, vault.CodeRange,
		vault.CodeRefMissing, vault.CodeRefType, vault.CodeRequired, vault.CodeSensitive, vault.CodeType, vault.CodeUnknownKey:
		return true
	}
	return false
}

func envelopeStates(method string, d map[string]any) map[string]any {
	sub := func(o, k string) (string, bool) {
		m, _ := d[o].(map[string]any)
		s, has := m[k].(string)
		return s, has
	}
	pairs := [][3]string{}
	switch method {
	case "status":
		pairs = [][3]string{{"config", "config", "state"}, {"config_loaded", "config", "loaded_state"},
			{"runtime", "runtime", "state"}, {"memory", "memory", "state"}, {"oom", "oom", "state"}, {"tx", "tx", "state"}}
	case "audit":
		pairs = [][3]string{{"rule_sets", "rule_sets", "state"}, {"ports_listening", "ports", "listening"}, {"ports_note", "ports", "note"}}
	default:
		return nil
	}
	out := map[string]any{}
	for _, p := range pairs {
		v, has := sub(p[1], p[2])
		c := stateCode(v)
		if !has || c == "" {
			return nil
		}
		out[p[0]] = c
	}
	if method == "audit" {
		pools, _ := d["pools"].(map[string]any)
		direct, _ := pools["direct"].(map[string]any)
		v, _ := direct["state"].(string)
		c := stateCode(v)
		if c == "" {
			return nil
		}
		out["pools"] = c
	}
	return out
}

// stateCode maps the legacy display state values to ASCII codes ("" =
// unmapped). Keep in sync with contracts/envelope.schema.json $defs/state.
func stateCode(s string) string {
	switch s {
	case "未知":
		return "unknown"
	case "已配置":
		return "configured"
	case "未配置":
		return "not_configured"
	case "已加载":
		return "loaded"
	case "未加载":
		return "not_loaded"
	case "运行中":
		return "running"
	case "失败":
		return "failed"
	case "未运行":
		return "stopped"
	case "P1 被动只读，不做主动探测":
		return "passive_read_only"
	}
	return ""
}

// detailCode maps the legacy English detail / reason strings to ASCII codes
// ("" = unmapped). Keep in sync with contracts/envelope.schema.json
// $defs/detail_code.
func detailCode(s string) string {
	switch s {
	case "usage: homenet list|call <method>", "usage: homenet call <method>":
		return "usage"
	case "unsupported method":
		return "unsupported_method"
	case "snapshot directory unavailable":
		return "snapshot_dir_unavailable"
	case "parameters must be empty, {} or null", "invalid parameters":
		return "invalid_params"
	case "invalid scope or groups":
		return "invalid_scope_or_groups"
	case "invalid generation_id":
		return "invalid_generation_id"
	case "unknown parameter":
		return "unknown_param"
	case "invalid snapshot name":
		return "invalid_snapshot_name"
	case "invalid confirm": // v1.6.0 PR D
		return "invalid_confirm"
	case "invalid confirm_window": // v1.6.0 PR H
		return "invalid_confirm_window"
	case "confirm is required":
		return "confirm_required"
	case "intent.json invalid":
		return "intent_invalid"
	case "stale_generation":
		return "stale_generation"
	case "an unfinished transaction exists; only task_start_rollback is allowed":
		return "pending_tx"
	case "cannot resolve own executable":
		return "self_exe_unresolved"
	case "another task is active":
		return "task_busy"
	case "task start failed":
		return "task_start_failed"
	case "task_id is required and must match the task id format":
		return "task_id_invalid"
	case "task not found":
		return "task_not_found"
	case "task file unreadable":
		return "task_file_unreadable"
	case "confirm must equal the vps_id":
		return "confirm_mismatch"
	case "vps_id is not whitelisted":
		return "vps_not_whitelisted"
	// v1.5.0 PR A: settled-health reasons of a failed recovery / rollback
	// (already ASCII codes; listed so they reach detail_code).
	case "proxy_disabled_after_restore", "proxy_service_not_running", "core_not_running", "core_ambiguous",
		"core_config_mismatch", "core_unstable", "controller_unreachable":
		return s
	}
	return ""
}

// addEnvelope sets body["envelope"] for every reply that carries "ok".
func addEnvelope(v map[string]any) {
	if _, has := v["ok"]; !has {
		return
	}
	if e := envelopeOf(v); e != nil {
		v["envelope"] = e
	}
}
