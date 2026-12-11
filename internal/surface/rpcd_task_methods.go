package surface

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/task"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// rpcd entry for the P2 task methods (blueprint §2.2). This file runs in the
// rpcd process: it validates parameters, takes task.lock, writes the queued
// file and spawns `__task-run` via the task package. It must never import
// txn (ruling C2-1); business closures are assembled in taskrun_*.go.

// taskStartActions maps the 4 physical ubus methods to task action labels.
var taskStartActions = map[string]string{
	"task_start_probe":    "probe",
	"task_start_sync":     "sync",
	"task_start_apply":    "apply",
	"task_start_rollback": "rollback",
	// T-C V2-4: diag group; read-only MCP pull, runner never imports txn.
	"task_start_nezha_pull": "nezha_pull",
	// v1.6.0 PR D: admin; adoption apply (confirm = the preview hash) / restore
	"task_start_adopt":         "adopt",
	"task_start_adopt_restore": "adopt_restore",
	// v2.0.0: diag; GeoIP / GeoSite (+ LightGBM) refresh through the controller
	"task_start_data_refresh": "data_refresh",
	// v2.1.3: diag; one subscription provider re-fetched through the controller
	"task_start_sub_update": "sub_update",
}

// rpcdSignatures is the G3 `list` output (§2.2): 8 methods.
func rpcdSignatures() map[string]any {
	return map[string]any{
		"status": map[string]any{}, "snapshots": map[string]any{},
		// B4: optional scope/groups (B1: groups may also be a string array).
		// The declared ubus type stays "string" (frozen v2 list type). It is
		// advisory: rpcd's exec plugin (plugin.c rpc_plugin_parse_signature)
		// only builds the policy that ubusd stores for `ubus -v list`;
		// libubus ubus_process_invoke never parses the call against it and
		// rpc_plugin_call forwards blobmsg_format_json(msg) as is, so an
		// array reaches this process over ubus / rpcd and the CLI alike
		// (openwrt/rpcd + openwrt/ubus master, read in v1.3 B2; not run on
		// hardware in Stage 1).
		"task_start_probe": map[string]any{"scope": "string", "groups": "string"},
		"task_start_sync":  map[string]any{}, "task_start_apply": map[string]any{"generation_id": "string", "confirm_window": "string"}, // T-C V2-2  // v1.6.0 PR H: + confirm_window ("1")
		"task_start_rollback":      map[string]any{"snapshot": "string"},
		"task_status":              map[string]any{"task_id": "string"},
		"task_start_nezha_pull":    map[string]any{},                    // T-C V2-4
		"task_start_adopt":         map[string]any{"confirm": "string"}, // v1.6.0 PR D
		"task_start_adopt_restore": map[string]any{},
		"task_start_data_refresh":  map[string]any{},                // v2.0.0
		"task_start_sub_update":    map[string]any{"sub": "string"}, // v2.1.3
	}
}

func isTaskMethod(m string) bool {
	_, ok := taskStartActions[m]
	return ok || m == "task_status"
}

// readParams reads the bounded stdin (64 KiB, rest drained up to 1 MiB) and
// decodes it. Empty input and `null` are an empty object; anything that is
// not a JSON object with string values is invalid.
func readParams() (map[string]string, bool) {
	raw := readBoundedStdin()
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return map[string]string{}, true
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(t))
	if err := dec.Decode(&m); err != nil || m == nil || dec.More() {
		return nil, false
	}
	out := map[string]string{}
	for k, v := range m {
		s, ok := v.(string)
		if !ok && k == "groups" { // B1: task_start_probe groups may be a JSON array
			s, ok = probeGroupsArray(v)
		}
		if !ok {
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

// rpcSessionKey is the field rpcd's HTTP /ubus bridge adds to every call's
// arguments (blueprint part 2 C3, PR-G3.3). It is a live login credential.
const rpcSessionKey = "ubus_rpc_session"

// stripRPCSession deletes exactly the rpcd-injected session key before the
// §2.2 whitelist checks, so the value is dropped at once: it never reaches
// task.Start Params, the task file, log_tail or any error detail. Only this
// one key is removed; other `ubus_*` keys stay unknown parameters. Its value
// is already guaranteed to be a JSON string: readParams rejects the whole
// input when any value (this one included) is not a string.
func stripRPCSession(p map[string]string) {
	delete(p, rpcSessionKey)
}

func readBoundedStdin() []byte {
	b, _ := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
	drainStdin()
	return b
}

// callTaskStart handles task_start_*. Business errors are ok:false, exit 0.
func callTaskStart(method string) int {
	params, ok := readParams()
	if !ok {
		return emitBusiness(method, "E_INVALID_PARAM", "invalid_params")
	}
	stripRPCSession(params)
	action := taskStartActions[method]
	if msg := checkStartParams(action, params); msg != "" {
		return emitBusiness(method, "E_INVALID_PARAM", msg)
	}
	if _, has := params["groups"]; has && action == "probe" { // B1: names must exist
		names, known := compiler.GroupNames(compiler.StagingDir(platform.LoadCLIEnv().StagingDir))
		if probeGroupsUnknown(params, names, known) {
			return emitVPSFieldError(method, "groups", vault.CodeEnum)
		}
	}
	cfg := platform.LoadPaths()
	if action != "rollback" && (exists(cfg.TXState) || exists(cfg.Pending)) {
		return emitBusiness(method, "E_PENDING_TX", "pending_tx")
	}
	if code, msg := checkGenerationEntry(action, params); code != "" {
		return emitBusiness(method, code, msg)
	}
	probe := action == "probe"
	if left := probeCooldown(params, cfg.EnvCheckCache, time.Now()); probe && left > 0 {
		return writeJSON(map[string]any{"ok": false, "schema_version": policy.SchemaVersion, "method": method,
			"code": "E_RATE_LIMIT", "retry_after_s": left})
	}
	exe, err := os.Executable()
	if err != nil {
		return emitBusiness(method, "E_INTERNAL", "self_exe_unresolved")
	}
	if action == "adopt" && params["confirm"] == "" && !taskBusy() { // v1.6.0 PR D (busy wins, like every start)
		return emitBusiness(method, "E_INVALID_PARAM", "confirm_required")
	}
	if action == "sub_update" && params["sub"] == "" && !taskBusy() { // v2.1.3 (busy wins, like adopt)
		return emitBusiness(method, "E_INVALID_PARAM", "sub_required")
	}
	rec, err := task.Start(task.StartSpec{Dir: platform.TaskRunDir(), Action: action, Params: params, Exe: exe, Env: os.Environ()})
	switch {
	case errors.Is(err, task.ErrBusy):
		return emitBusiness(method, "E_BUSY", "task_busy")
	case err != nil:
		return emitBusiness(method, "E_INTERNAL", "task_start_failed")
	}
	if probe { // B1: only an accepted task starts the scope's cooldown
		probeCooldownStamp(params, cfg.EnvCheckCache, time.Now())
	}
	return writeJSON(map[string]any{
		"ok": true, "schema_version": policy.SchemaVersion, "method": method,
		"task_id": rec.TaskID, "action": action, "state": string(rec.State), "accepted_at": rec.AcceptedAt,
	})
}

// checkStartParams enforces the §2.2 parameter whitelist: only rollback
// accepts {snapshot?}, validated by the same gate as the CLI entry.
func checkStartParams(action string, p map[string]string) string {
	for k, v := range p {
		if action == "probe" && (k == "scope" || k == "groups") { // B4
			if !probeScopeOK(p) {
				return "invalid_scope_or_groups"
			}
			continue
		}
		if action == "adopt" && k == "confirm" { // v1.6.0 PR D: 12 lowercase hex
			if len(v) != 12 || strings.Trim(v, "0123456789abcdef") != "" {
				return "invalid_confirm"
			}
			continue
		}
		if action == "apply" && k == "confirm_window" { // v1.6.0 PR H
			if v != "1" {
				return "invalid_confirm_window"
			}
			continue
		}
		if action == "sub_update" && k == "sub" { // v2.1.3: the intent airport id grammar
			if !reSubParam.MatchString(v) {
				return "invalid_sub"
			}
			continue
		}
		if action == "apply" && k == "generation_id" {
			if !compiler.ValidGenerationID(v) {
				return "invalid_generation_id"
			}
			continue
		}
		if action != "rollback" || k != "snapshot" {
			return "unknown_param"
		}
		if !platform.RollbackSnapshotNameOK(v) {
			return "invalid_snapshot_name"
		}
	}
	if action == "apply" && p["generation_id"] == "" {
		return "invalid_generation_id"
	}
	return ""
}

// reSubParam is the intent airport id grammar (v2.1.3 task_start_sub_update).
var reSubParam = regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`)

// taskBusy reports a held task lock (probe only; released at once).
func taskBusy() bool {
	f, err := platform.TryLockFile(filepath.Join(platform.TaskRunDir(), "task.lock"))
	if err != nil {
		return errors.Is(err, platform.ErrLocked)
	}
	f.Close()
	return false
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// callTaskStatus is read-only: no writes, no lock, no fork.
func callTaskStatus() int {
	const method = "task_status"
	params, ok := readParams()
	stripRPCSession(params) // nil-safe when !ok
	id, has := params["task_id"]
	if !ok || !has || len(params) != 1 || !task.ValidID(id) {
		return emitBusiness(method, "E_INVALID_PARAM", "task_id_invalid")
	}
	st, err := task.Get(platform.TaskRunDir(), id)
	switch {
	case errors.Is(err, task.ErrNotFound):
		return emitBusiness(method, "E_NOT_FOUND", "task_not_found")
	case err != nil:
		return emitBusiness(method, "E_INTERNAL", "task_file_unreadable")
	}
	return writeJSON(statusBody(st))
}

func statusBody(st task.Status) map[string]any {
	out := map[string]any{
		"ok": true, "schema_version": policy.SchemaVersion, "method": "task_status",
		"source": policy.Source, "collected_at": nowUTC(),
		"task_id": st.TaskID, "action": st.Action, "state": string(st.State), "stale": st.Stale,
		"accepted_at": st.AcceptedAt, "started_at": nullable(st.StartedAt), "finished_at": nullable(st.FinishedAt),
		"deadline_seconds": st.DeadlineSeconds, "exit_code": st.ExitCode,
		"result_code": nullable(st.ResultCode), "reason": nullable(st.Reason),
		"generation_id": nullable(st.GenerationID), "log_tail": st.LogTail,
	}
	if len(st.ListStageMS) > 0 {
		out["list_stage_ms"] = st.ListStageMS
	}
	if st.Result != nil { // B4 (Contract v2): additive structured result
		out["result"] = st.Result
		for _, k := range []string{"warn_codes", "attribution"} { // spec §6 top-level aliases
			if v, ok := st.Result[k]; ok {
				out[k] = v
			}
		}
	}
	return out
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return redact.StripCRLF(redact.String(s))
}

// emitBusiness writes an ok:false business error (exit 0, §1.1).
// v1.6.0 byte budget: kept out of line (called from many sites; inlining
// copies cost several KiB of router binary).
//
//go:noinline
func emitBusiness(method, code, detail string) int {
	emitError(method, code, detail)
	return 0
}

// checkGenerationEntry is the apply entry check (ruling 8.2, first of the
// two checks): only through the compiler's read-only staging query, never
// txn. Apply parameters have already been validated.
func checkGenerationEntry(action string, p map[string]string) (string, string) {
	gen := p["generation_id"]
	if action != "apply" {
		return "", ""
	}
	md := compiler.DetectMode(platform.EtcDir())
	if md.Kind == compiler.ModeInvalid {
		return "E_VALIDATION", "intent_invalid"
	}
	stage := compiler.StagingDir(platform.LoadCLIEnv().StagingDir)
	if !md.V4() || compiler.CheckGeneration(stage, gen) != nil {
		return "E_STALE", "stale_generation"
	}
	return "", ""
}
