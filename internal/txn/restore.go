package txn

import (
	"context"
	"os"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// runInit runs an init script (or the network init) in the foreground with
// inherited stdio, never capturing it (bash `_run_interruptible` /
// `"$OPENCLASH_INIT" start 9>&-`): a daemonized grandchild holding the
// streams cannot turn a successful start into a failure. true when rc==0.
func (e *Engine) runInit(ctx context.Context, path, verb string) bool {
	code, err := platform.RunInherit(ctx, path, []string{verb})
	return err == nil && code == 0
}

// verifyArchive is the native safety gate: archive guard (location, name,
// symlink, sha256, bomb limits) then policy safe-restore --dry-run
// --require-manifest. "" = pass.
func (e *Engine) verifyArchive(snap string) bool {
	if reason := e.guardSnapshot(snap); reason != "" {
		e.Warn("[restore-guard] " + reason)
		return false
	}
	res := policySafeRestore(e.Env.BackupDir, snap, e.Env.RestoreRoot, true)
	errText, code := res.ErrText, res.Code
	e.stderrRaw(errText)
	return code == 0
}

// restoreSnapshot ports restore_snapshot (homenet:2903-2959) with the native
// guard in front of the policy restore (which re-verifies sha256 itself).
func (e *Engine) restoreSnapshot(ctx context.Context, snap string) bool {
	if !e.verifyArchive(snap) {
		return false
	}
	if isExecutable(e.Env.OpenClashInit) && !e.runInit(ctx, e.Env.OpenClashInit, "stop") {
		e.Warn("恢复前停止 OpenClash 返回非零，继续执行安全文件恢复")
	}
	previous := e.oldSubs
	if previous == nil {
		previous = e.activeSources()
	}
	res := policySafeRestore(e.Env.BackupDir, snap, e.Env.RestoreRoot, false)
	out, errText, code := res.OutText, res.ErrText, res.Code
	e.stderrRaw(errText)
	if code != 0 {
		return false
	}
	if platform.LookPath("uci") != "" {
		_, _, _, _ = e.Run.Run(ctx, "uci", []string{"revert", "openclash"}, nil)
	}
	needReload := true
	switch strings.TrimRight(out, "\n") {
	case "NETWORK_RELOAD=0":
		needReload = false
	case "NETWORK_RELOAD=1":
	default:
		e.Warn("未获取到有效 network reload 判据，按保守策略执行 network reload")
	}
	if isFile(e.Env.CacheDB) && os.Remove(e.Env.CacheDB) != nil {
		return false
	}
	sources := e.activeSources()
	if !e.alignSubscriptions(previous, sources) {
		e.Warn("无法安全恢复原订阅缓存，请检查存储状态")
		return false
	}
	e.restoreLKGIfBroken(sources)
	if !e.checkRestoredConfig(ctx) {
		return false
	}
	return e.reloadAndStart(ctx, needReload)
}

func (e *Engine) checkRestoredConfig(ctx context.Context) bool {
	cfg := e.liveCfg()
	if !isFile(cfg) {
		return true
	}
	if !nonEmptyFile(cfg) {
		e.Warn("恢复后主配置为空: " + cfg)
		return false
	}
	if b, err := os.ReadFile(cfg); err == nil && strings.Contains(string(b), "<INPUT_") {
		e.Warn("恢复后主配置仍含 <INPUT_...> 占位符: " + cfg)
		return false
	}
	if isExecutable(e.Env.CoreBin) && !e.corePrecheck(ctx, cfg) {
		e.Warn("恢复后内核静态配置校验失败")
		return false
	}
	return true
}

func (e *Engine) reloadAndStart(ctx context.Context, needReload bool) bool {
	if needReload {
		root, ni := e.Env.RestoreRoot, e.Env.NetworkInit
		if (root == "/" || ni != "/etc/init.d/network") && isExecutable(ni) && !e.runInit(ctx, ni, "reload") {
			return false
		}
	} else {
		e.Log("本次恢复未涉及 network/wireless 配置，跳过 network reload")
	}
	if isExecutable(e.Env.OpenClashInit) && !e.runInit(ctx, e.Env.OpenClashInit, "start") {
		return false
	}
	return e.restoredHealthy(ctx)
}

// restoredHealthy ports verify_restored_service_health (homenet:2878-2901).
func (e *Engine) restoredHealthy(ctx context.Context) bool {
	if e.Env.ProbeServiceCmd != "" {
		if _, code := platform.RunShell(ctx, e.Env.ProbeServiceCmd); code != 0 {
			e.Warn("恢复后服务健康校验失败（PROBE_SERVICE_CMD 返回非零）")
			return false
		}
		return true
	}
	if e.Env.RestoreRoot != "/" {
		return true
	}
	// v1.5.0 PR A: a bare pgrep accepted a core that lived for one look
	// before OpenClash's start_fail disabled it (seen on a real router).
	if !e.settledHealthy(ctx) {
		return false
	}
	id, tok := e.settleSample(ctx)
	if tok != "" {
		e.RecoveryReason = ReasonUnstable
		return false
	}
	raw, err := platform.ReadRegularFile(id.Cfg, 4<<20)
	if err != nil || !e.recoverNetwork(ctx, &hotState{running: id.Cfg, pid: id.PID}, raw) {
		e.RecoveryReason = "restored_network_unverified"
		return false
	}
	return true
}

func intOr(raw string, def int) int {
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return n
}
