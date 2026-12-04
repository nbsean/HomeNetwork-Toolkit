// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import "strings"

// §20 unified result envelope (v1.4 S1 P3), additive and capability-gated.
//
// Every affected reply keeps its exact legacy shape; this file adds one
// top-level "envelope" object (contracts/envelope.schema.json):
//
//	success  {"ok":true,  "code":"<outcome>", "data":{...}}
//	refusal  {"ok":false, "code":"E_*", "detail_code":"<cause>", "path":"<field>"}
//
// status / intent_get announce it with capabilities.envelope_v3=true; a
// client that does not see that flag ignores the key and reads the legacy
// fields, which never change meaning. The codes are ASCII snake_case (the
// E_* half is the frozen error set) so a client can pick its own copy
// instead of translating backend text. Removing text is not part of the
// contract: the legacy human strings stay exactly as they were.

// envelopeOutcomeCodes maps a method to its success code. The union of these
// values and the E_* set is envelope.schema.json's code enum.
var envelopeOutcomeCodes = map[string]string{
	"status":        "status_ok",
	"audit":         "audit_ok",
	"audit_v4":      "audit_ok",
	"snapshots":     "snapshots_ok",
	"intent_get":    "intent_get_ok",
	"render_report": "report_ok",
}

// outcomeCode is the success code of a method ("ok" when it has no specific
// token).
func outcomeCode(method string) string {
	if c, ok := envelopeOutcomeCodes[method]; ok {
		return c
	}
	return "ok"
}

// detailCodes maps the fixed English business detail of a refusal to its
// machine cause. An unknown detail (a diagnostic assembled from values, or
// no detail at all) gets no detail_code: the code stays authoritative.
var detailCodes = map[string]string{
	"an unfinished transaction exists; only task_start_rollback is allowed": "pending_transaction",
	"another task is active":                                "another_task_active",
	"cannot resolve own executable":                         "executable_unresolved",
	"invalid generation_id":                                 "generation_id_invalid",
	"invalid scope or groups":                               "probe_scope_invalid",
	"invalid snapshot name":                                 "snapshot_invalid",
	"intent.json invalid":                                   "intent_invalid",
	"parameters must be empty, {} or null":                  "parameters_invalid",
	"snapshot directory unavailable":                        "snapshot_dir_unavailable",
	"stale_generation":                                      "stale_generation",
	"task file unreadable":                                  "task_file_unreadable",
	"task not found":                                        "task_not_found",
	"task start failed":                                     "task_start_failed",
	"task_id is required and must match the task id format": "task_id_invalid",
	"unknown parameter":                                     "parameter_unknown",
	"unsupported method":                                    "method_unsupported",
	"usage: homenet list|call <method>":                     "usage",
}

// detailCode is the machine cause of a fixed detail string ("" when the
// detail is not a constant).
func detailCode(detail string) string { return detailCodes[detail] }

// reasonCode is the stable class of a task reason. Existing reasons are
// already snake_case; the few composite ones keep their class and their
// parameters in the legacy field only:
//
//	deadline_exceeded;wind_down_cap_reached -> deadline_exceeded
//	deadline_exceeded;action_panic         -> deadline_exceeded
//
// The result is always ASCII snake_case, so a client can key copy on it.
func reasonCode(reason string) string {
	if i := strings.IndexByte(reason, ';'); i >= 0 {
		reason = reason[:i]
	}
	out := make([]byte, 0, len(reason))
	for i := 0; i < len(reason); i++ {
		c := reason[i]
		switch {
		case c >= 'A' && c <= 'Z':
			out = append(out, c+('a'-'A'))
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_':
			out = append(out, c)
		case len(out) > 0 && out[len(out)-1] != '_':
			out = append(out, '_')
		}
	}
	for len(out) > 0 && out[len(out)-1] == '_' {
		out = out[:len(out)-1]
	}
	if len(out) == 0 || (out[0] >= '0' && out[0] <= '9') {
		return "other"
	}
	return string(out)
}

// envelopeOK builds a success envelope (data is omitted when nil).
func envelopeOK(code string, data map[string]any) map[string]any {
	env := map[string]any{"ok": true, "code": code}
	if len(data) > 0 {
		env["data"] = data
	}
	return env
}

// envelopeErr builds a refusal envelope; empty detailCode / path are omitted.
func envelopeErr(code, detail, path string) map[string]any {
	env := map[string]any{"ok": false, "code": code}
	if d := detailCode(detail); d != "" {
		env["detail_code"] = d
	}
	if path != "" {
		env["path"] = path
	}
	return env
}

// envelopeStates renders a state-code map as envelope.data.states.
func envelopeStates(codes map[string]string) map[string]any {
	if len(codes) == 0 {
		return nil
	}
	states := make(map[string]any, len(codes))
	for k, v := range codes {
		states[k] = v
	}
	return map[string]any{"states": states}
}

// addEnvelope attaches env as the reply's top-level envelope.
func addEnvelope(out map[string]any, env map[string]any) map[string]any {
	out["envelope"] = env
	return out
}
