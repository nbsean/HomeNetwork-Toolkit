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
	res := policySafeRestore(e.Env.BackupDir, snap, e.Env.RestoreRoot, true, true)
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
	res := policySafeRestore(e.Env.BackupDir, snap, e.Env.RestoreRoot, false, true)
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
	if !e.checkRestoredConfig(ctx) {
		return false
	}
	return e.reloadAndStart(ctx, needReload)
}

func (e *Engine) checkRestoredConfig(ctx context.Context) bool {
	cfg := e.Env.TargetCfg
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
	if isExecutable(e.Env.CoreBin) && !e.corePrecheck(ctx, cfg, e.Env.LandingFile, e.Env.HighRiskFile) {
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
	tries := intOr(e.Env.RecoveryHealthAttempts, 3)
	interval := intOr(e.Env.RecoveryHealthInterval, 1)
	if e.Env.ApplySettleSecs == "0" {
		interval = 0
	}
	for i := 1; i <= tries; i++ {
		_, _, code, err := e.Run.Run(ctx, "pgrep", []string{"-fa", "clash_meta|mihomo|/etc/openclash/clash"}, nil)
		if err == nil && code == 0 {
			return true
		}
		if i < tries && interval > 0 {
			e.sleep(ctx, interval)
		}
	}
	e.Warn("恢复后未检测到运行中的 clash_meta/mihomo 进程")
	return false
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
