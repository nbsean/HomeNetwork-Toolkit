package surface

import (
	"context"
	"fmt"
	"io"
	"runtime/debug"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/task"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/txn"
)

// taskRunMain is `homenet __task-run <task_id>` (blueprint §1.1 row 3): the
// detached runner. Its stdio is /dev/null (task.Start), memory limit 64 MiB
// (ruling C.6). The business closures that call txn are assembled here, in
// the runner process only.
func taskRunMain(args []string) int {
	debug.SetMemoryLimit(64 << 20)
	platform.SetUmask077()
	// T-C V2-5: `__task-run <id> --pat-fd=4` carries a one-time secret on
	// fd 4 (fd 3 stays task.lock, checked by AdoptLockFD in task.Run). The
	// pipe is drained and closed before anything else runs.
	var secret []byte
	switch {
	case len(args) == 2 && args[1] == task.SecretArg:
		s, err := task.ReadSecretFD(task.SecretFD)
		if err != nil {
			return task.RunnerRejected
		}
		secret = s
	case len(args) != 1:
		return task.RunnerRejected
	}
	defer clear(secret)
	resolve := func(action string, params map[string]string) (task.Action, bool) {
		if intent.Recover(cfgDir()) != nil {
			return func(context.Context, io.Writer) task.Result {
				return task.Result{ExitCode: 1, ResultCode: "E_RECOVERY_REQUIRED"}
			}, true
		}
		if action == "vps_renew" || action == "vps_discover" || action == "vps_nodes" { // no txn
			s := secret
			secret = nil
			if vpsActionOf(params["mode"]) != action {
				clear(s)
				return nil, false
			}
			return vpsDeployAction(params, s)
		}
		if secret != nil {
			return nil, false
		}
		return resolveTaskAction(action, params)
	}
	return task.Run(task.RunSpec{Dir: platform.TaskRunDir(), TaskID: args[0], LockFD: task.LockFD, Resolve: resolve})
}

// resolveTaskAction maps a task file's action label to its closure.
func resolveTaskAction(action string, params map[string]string) (task.Action, bool) {
	switch action {
	case "access_install":
		return accessInstallAction(params["revision"]), true
	case "probe":
		groups := probeGroups(params)
		_, explicit := params["groups"]
		return func(ctx context.Context, log io.Writer) task.Result { return probeAction(ctx, log, groups, explicit) }, true
	case "nezha_pull": // T-C V2-4: taskrun_nezha_pull.go (no txn)
		return nezhaPullAction, true
	case "sync":
		return engineAction(func(ctx context.Context, e *txn.Engine) int {
			ctx = runtime.WithCoreDigest(ctx)
			code := e.Sync(ctx)
			envRefresh(ctx, nil, false)
			return code
		}), true
	case "apply":
		gen, win := params["generation_id"], params["confirm_window"] == "1"
		return engineAction(func(ctx context.Context, e *txn.Engine) int {
			e.GenerationID, e.WindowConfirmed = gen, win
			return e.Apply(ctx)
		}), true
	case "adopt", "adopt_restore": // v1.6.0 PR D (confirm "" = restore)
		return adoptAction(params["confirm"], params["confirm_window"] == "1"), true
	case "data_refresh": // v2.0.0
		return func(ctx context.Context, log io.Writer) task.Result {
			e := newTaskEngine(log)
			defer e.Close()
			code, st := e.DataRefresh(ctx)
			res := task.Result{ExitCode: code, ResultCode: "DATA_REFRESH_OK", Reason: st.Reason}
			if code != txn.ExitOK {
				res.ResultCode = "DATA_REFRESH_FAILED"
			}
			res.Data = map[string]any{"geo": st.Geo, "lgbm": st.LGBM, "pid_same": st.PIDSame}
			return res
		}, true
	case "sub_update": // v2.1.3
		sub := params["sub"]
		return func(ctx context.Context, log io.Writer) task.Result {
			e := newTaskEngine(log)
			defer e.Close()
			code, st := e.SubUpdate(ctx, sub)
			res := task.Result{ExitCode: code, ResultCode: "SUB_UPDATE_OK", Reason: st.Reason}
			if code != txn.ExitOK {
				res.ResultCode = "SUB_UPDATE_FAILED"
			}
			res.Data = map[string]any{"sub": st.Sub, "result": st.Result, "pid_same": st.PIDSame}
			if st.Diagnostic != "" {
				res.Data["diagnostic"], res.Data["retained"] = st.Diagnostic, st.Retained
			}
			if st.After != nil {
				res.Data["nodes"], res.Data["alive"] = st.After.Nodes, st.After.Alive
				if st.Compared {
					res.Data["added"], res.Data["removed"] = st.Added, st.Removed
				}
			}
			return res
		}, true
	case "rollback":
		snap := params["snapshot"]
		if snap != "" && !platform.RollbackSnapshotNameOK(snap) {
			return nil, false
		}
		return engineAction(func(ctx context.Context, e *txn.Engine) int { return e.Rollback(ctx, snap) }), true
	}
	return nil, false
}

// newTaskEngine builds a txn.Engine whose every output line goes to the
// task log writer (redacted there, I4) with the CLI line prefixes.
func newTaskEngine(log io.Writer) *txn.Engine {
	line := func(prefix string) func(string) {
		return func(s string) { fmt.Fprintln(log, prefix+s) }
	}
	raw := func(s string) { io.WriteString(log, s) }
	env := platform.LoadCLIEnv()
	// §2.1.4: PROBE_SERVICE_CMD / RUNTIME_PROC_CMD (/bin/sh -c seams) are
	// CLI-only; task mode ignores them.
	env.ProbeServiceCmd, env.RuntimeProcCmd = "", ""
	return &txn.Engine{
		Env: env, Run: platform.ExecRunner{},
		Log: line("[homenet] "), Warn: line("[homenet][WARN] "), Err: line("[homenet][ERR] "),
		RawErr: raw, Out: raw,
	}
}

// engineAction wraps an Engine command as a task.Action. The tx lock is the
// engine's own; the process exit (or Close) releases it.
func engineAction(run func(context.Context, *txn.Engine) int) task.Action {
	return func(ctx context.Context, log io.Writer) task.Result {
		e := newTaskEngine(log)
		defer e.Close()
		code := run(ctx, e)
		res := task.Result{ExitCode: code, ResultCode: resultCode(code), GenerationID: e.GenerationOut}
		res.Reason = txn.ResultReason(code, e)          // v1.5.0 PR A: settled-health reason
		if res.Reason == "" && e.RecoveryReason != "" { // v1.6.0 PR H: hot reload / window reasons
			res.Reason = e.RecoveryReason
		}
		if e.Stale {
			res.ResultCode, res.Reason = "E_STALE", "stale_generation"
		}
		// B4 (Contract v2): warn codes of the sync/apply generation, and the
		// structured attribution of a recovered apply.
		if e.WarnCodes != nil || e.NetworkState != "" || e.NetworkIssue != "" || e.SourceIssue != "" {
			res.Data = map[string]any{"warn_codes": e.WarnCodes}
			if e.NetworkState != "" {
				res.Data["network_state"] = e.NetworkState
			}
			if e.NetworkIssue != "" {
				res.Data["network_issue"] = e.NetworkIssue
			}
			if e.SourceIssue != "" {
				res.Data["source_issue"] = e.SourceIssue
			}
			if code == txn.ExitRestored && e.Attribution != nil {
				res.Data["attribution"] = e.Attribution
			}
		}
		addCommitWarnings(&res, e)
		return res
	}
}

// Adoption also calls Apply. Both tasks must report the same persistence
// failures even when the controller already accepted the new configuration.
func addCommitWarnings(res *task.Result, e *txn.Engine) {
	if e.RollbackIssue == "" && e.PersistenceIssue == "" {
		return
	}
	if res.Data == nil {
		res.Data = map[string]any{}
	}
	if e.RollbackIssue != "" {
		res.Data["rollback_issue"] = e.RollbackIssue
	}
	if e.PersistenceIssue != "" {
		res.Data["persistence_issue"] = e.PersistenceIssue
	}
	if res.ExitCode == txn.ExitOK && !e.Stale {
		res.ResultCode = "APPLIED_WITH_WARNING"
		if e.GenerationOut == "" && e.PersistenceIssue == "" {
			res.ResultCode = "ROLLBACK_WITH_WARNING"
		}
	}
}

// adoptAction (v1.6.0 PR D): adoption apply (confirm set) or restore.
func adoptAction(confirm string, window bool) task.Action {
	return func(ctx context.Context, log io.Writer) task.Result {
		e := newTaskEngine(log)
		defer e.Close()
		e.WindowConfirmed = window
		rc := runAdopt(ctx, e, confirm)
		res := task.Result{ExitCode: rc, ResultCode: resultCode(rc), Reason: e.AdoptReason(), GenerationID: e.GenerationOut}
		if e.Stale {
			res.ResultCode = "E_STALE"
		}
		addCommitWarnings(&res, e)
		return res
	}
}

// Only the all/legacy task performs the same full checks as `homenet probe`.
func probeAction(ctx context.Context, log io.Writer, groups []string, explicit bool) task.Result {
	e := newTaskEngine(log)
	p := e.ProbeEnv(false)
	p.Groups, p.RequireGroups = groups, explicit
	if _, ok := p.ProbeConnectivity(ctx, compiler.ConfigPath(e.Env.ConfigDir)); !ok {
		return task.Result{ExitCode: 1, ResultCode: "PROBE_FAILED"}
	}
	return task.Result{ExitCode: 0, ResultCode: "PROBE_OK"}
}

// resultCode maps the §2.1.2 exit contract to a result token.
func resultCode(code int) string {
	switch code {
	case txn.ExitOK:
		return "OK"
	case txn.ExitRestored:
		return "APPLY_FAILED_RESTORED"
	case txn.ExitRestoreF:
		return "RESTORE_FAILED"
	case txn.ExitSIGINT, txn.ExitSIGTERM:
		return "SIGNALLED_AFTER_COMMIT"
	}
	return "ERROR"
}
