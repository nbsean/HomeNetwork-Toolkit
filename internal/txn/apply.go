package txn

import (
	"context"
	"os"
	"path/filepath"
	"strconv"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// Apply ports cmd_apply (homenet:2520-2707). Phase order is the bash one:
// PENDING_STOP → CLEANING_CACHE → PROMOTING → UCI_COMMITTING → STARTING →
// PROBING → COMMITTING. Any failure (or SIGINT/SIGTERM while the transaction
// is active) restores the snapshot and exits 2 (restored) or 3 (restore
// failed, pending kept).
func (e *Engine) Apply(ctx context.Context) int {
	md, ok, code := e.modeGate("apply")
	if !ok {
		return code
	}
	e.Log("=== [apply] flock 互斥 -> 代际校验 -> 完整快照 -> 持久化 pending -> 停服清缓存 -> 原子发布 -> 探活（0/1/2/3）===")
	if e.DryRun {
		e.applyDryRun()
		return ExitOK
	}
	if e.nonRootRefused() {
		return e.fail("preflight 失败：homenet apply 需要 root 权限")
	}
	if !e.acquireLock() {
		return ExitErr
	}
	gen, ok := e.preflightFor(ctx, md)
	if !ok {
		return ExitErr
	}
	snap := e.createSnapshot()
	if snap == "" {
		return e.fail("快照创建或空间/可恢复性自检失败，已中止发布（未停服、未修改现网）")
	}
	base := filepath.Base(snap)
	e.tx.snap, e.tx.snapBase, e.tx.genID = snap, base, gen
	if writeMarker(e.backup("pending"), base) != nil {
		return e.fail("无法持久化 pending 标记，已中止发布（未停服、未修改现网）")
	}
	e.writeState("PENDING_STOP", "snapshot_committed")
	e.Log("已创建受管清单快照并持久化 pending 标记: " + base + " (chmod 600)")

	return e.transact(ctx)
}

// transact runs the destructive part with the recovery guard: a phase
// failure, a signal, or a panic all end in runRecovery (exit 2/3).
func (e *Engine) transact(ctx context.Context) (code int) {
	phaseCtx := e.beginTx(ctx)
	defer func() {
		if r := recover(); r != nil {
			code = e.runRecovery("unexpected_exit_1")
		}
	}()
	if !e.runPhases(phaseCtx) {
		return e.runRecovery(e.failReason())
	}
	if sig := e.enterCommit(); sig != "" {
		return e.runRecovery("signal_" + sig)
	}
	return e.commit()
}

func (e *Engine) applyDryRun() {
	e.Log("[dry-run] 1) 获取 " + e.backup(".homenet.lock") + " 互斥锁，核查无未完成 pending 事务与代际清单完整性")
	e.Log("[dry-run] 2) 全量预检 + statvfs 块级空间预算（保留 " + strconv.Itoa(e.Env.KeepSnapshots) + " 份 + " + strconv.Itoa(e.Env.MinFreeMiB) + " MiB 余量）")
	e.Log("[dry-run] 3) 打包白名单受管文件清单至 " + e.backup("openclash-backup-<UNIQUE>.tar.gz") + " + .sha256 并持久化 pending")
	e.Log("[dry-run] 4) 备份 LKG 订阅缓存 -> 安装 INT/TERM/EXIT 幂等恢复 trap -> 停服 -> 清理 " + e.Env.CacheDB + " -> 原子发布 -> 切 UCI -> 校验/恢复 LKG -> 启服 -> 探活（0成功 / 1预检失败 / 2失败已回滚 / 3回滚失败）")
}

// runPhases executes the destructive phases; false = roll back.
func (e *Engine) runPhases(ctx context.Context) bool {
	e.saveLKG()
	if !e.runInit(ctx, e.Env.OpenClashInit, "stop") {
		e.Warn("停止 OpenClash 失败，触发回滚")
		return false
	}
	for _, step := range []func(context.Context) bool{e.phaseCleanCache, e.phasePromote, e.phaseUCI, e.phaseStart, e.phaseProbe} {
		if ctx.Err() != nil || !step(ctx) {
			return false
		}
	}
	return ctx.Err() == nil
}

func (e *Engine) phaseCleanCache(ctx context.Context) bool {
	e.writeState("CLEANING_CACHE", "")
	if !isFile(e.Env.CacheDB) {
		return true
	}
	ok := os.Remove(e.Env.CacheDB) == nil
	if !ok {
		e.Warn("清理 " + e.Env.CacheDB + " 失败")
	}
	e.Log("已清理旧缓存: " + e.Env.CacheDB)
	return ok
}

func (e *Engine) phasePromote(ctx context.Context) bool {
	e.writeState("PROMOTING", "")
	if e.v4 != nil {
		return e.promoteV4()
	}
	res := policy.StagingPromote(e.Env.StagingDir, e.Env.SecretsFile, e.Env.TargetCfg, e.Env.LandingFile, e.Env.HighRiskFile, e.ruleLink())
	out, errText, code := res.OutText, res.ErrText, res.Code
	e.passthrough([]byte(out), []byte(errText))
	if code != 0 {
		e.Warn("代际 " + e.tx.genID + " 原子发布失败，触发回滚")
		return false
	}
	e.Log("已从代际 " + e.tx.genID + " 原子发布配置至现网路径")
	return true
}

func (e *Engine) phaseStart(ctx context.Context) bool {
	e.writeState("STARTING", "")
	e.restoreLKGIfBroken()
	// v4 seed: after stop (v3 caches quiescent) and after the LKG restore
	// (a v4 LKG copy of the same sub_* wins), before the core first loads.
	e.seedV4Caches()
	if !e.runInit(ctx, e.Env.OpenClashInit, "start") {
		e.Warn("启动 OpenClash 失败，触发回滚")
		return false
	}
	return true
}

// phaseProbe maps the internal probe sub-phase codes: 11/12 (and any other
// non-zero) only ever trigger recovery, i.e. external exit 2/3.
func (e *Engine) phaseProbe(ctx context.Context) bool {
	e.writeState("PROBING", "")
	settle := e.Env.ApplySettleSecs
	if settle == "" {
		settle = "12"
	}
	if settle != "0" {
		if n, err := strconv.Atoi(settle); err == nil && n > 0 {
			e.sleep(ctx, n)
		}
	}
	if ctx.Err() != nil {
		return false
	}
	switch rc := e.probePhase(ctx); rc {
	case 0:
		return true
	case probeFailed:
		e.Warn("双路探活未通过，触发自动快照回滚！")
	case policyFailed:
		e.Warn("运行态策略一致性校验未通过，触发自动快照回滚！")
	default:
		e.Warn("探活或运行态策略校验异常退出 (" + strconv.Itoa(rc) + ")，触发自动快照回滚！")
	}
	e.attributeFailure() // B2
	return false
}

// commit ports homenet 2698-2706. A SIGINT/SIGTERM that lands in the commit
// window never triggers recovery and never interrupts the tail: every step
// (last, pending, tx-state, staging cleanup, prune) completes first, then the
// first such signal decides the exit code, 130 (INT) / 143 (TERM), like bash
// (design decision). The Notify registration stays installed throughout.
func (e *Engine) commit() int {
	if e.commitHook != nil {
		e.commitHook()
	}
	e.writeState("COMMITTING", "")
	_ = writeMarker(e.backup("last"), e.tx.snapBase)
	_ = os.Remove(e.backup("pending"))
	_ = os.Remove(e.backup("tx-state.json"))
	e.tx.mu.Lock()
	e.tx.active = false
	e.tx.mu.Unlock()
	if e.v4 != nil {
		e.v4Commit()
	} else if e.tx.genID != "" {
		_ = policy.StagingCleanup(e.Env.StagingDir, e.tx.genID)
	}
	e.prune(e.Env.KeepSnapshots)
	e.Log("APPLIED: 事务上线与真实双路探活全部通过！")
	return e.commitExit()
}

// commitExit closes the commit window and maps a signal received in it.
func (e *Engine) commitExit() int {
	e.tx.mu.Lock()
	defer e.tx.mu.Unlock()
	e.tx.done = true
	switch e.tx.commitSig {
	case "INT":
		return ExitSIGINT
	case "TERM":
		return ExitSIGTERM
	}
	return ExitOK
}

// uciManagedKeys are the 25 managed openclash.config keys of homenet
// 2591-2615 in the bash order (design decision C.2). dashboard_password is
// handled separately and preserved when it already holds a real value.
var uciManagedKeys = [][2]string{
	{"proxy_mode", "rule"}, {"operation_mode", "fake-ip"}, {"ipv6_enable", "0"}, {"ipv6_dns", "0"},
	{"enable_custom_dns", "0"}, {"enable_respect_rules", "1"}, {"append_wan_dns", "0"}, {"append_default_dns", "0"},
	{"custom_fallback_filter", "0"}, {"custom_name_policy", "0"}, {"custom_proxy_server_policy", "0"},
	{"custom_fakeip_filter", "0"}, {"custom_host", "0"}, {"enable_custom_clash_rules", "0"}, {"store_fakeip", "0"},
	{"enable_redirect_dns", "2"}, {"disable_udp_quic", "1"}, {"auto_update", "0"}, {"geo_auto_update", "0"},
	{"geoip_auto_update", "0"}, {"geosite_auto_update", "0"}, {"geoasn_auto_update", "0"}, {"lgbm_auto_update", "0"},
	{"auto_restart", "0"},
}

// UCIManagedKeyCount is config_path + the 24 switches = 25.
func UCIManagedKeyCount() int { return 1 + len(uciManagedKeys) }

func (e *Engine) uci(ctx context.Context, stdin []byte, args ...string) bool {
	_, _, code, err := e.Run.Run(ctx, "uci", args, stdin)
	return err == nil && code == 0
}

func (e *Engine) uciRevert(ctx context.Context) {
	_ = e.uci(ctx, nil, "revert", "openclash")
}

func (e *Engine) phaseUCI(ctx context.Context) bool {
	e.writeState("UCI_COMMITTING", "")
	dpw := ""
	if out, _, code, err := e.Run.Run(ctx, "uci", []string{"-q", "get", "openclash.config.dashboard_password"}, nil); err == nil && code == 0 {
		dpw = trimOut(out)
	}
	ok := e.uci(ctx, nil, "set", "openclash.config.config_path="+e.uciValue("config_path", e.Env.TargetCfg))
	for _, kv := range uciManagedKeys {
		ok = ok && e.uci(ctx, nil, "set", "openclash.config."+kv[0]+"="+e.uciValue(kv[0], kv[1]))
	}
	for _, kv := range e.smartUCI() { // v1.5.0 PR A Tier 1, same single commit
		ok = ok && e.uci(ctx, nil, "set", "openclash.config."+kv[0]+"="+kv[1])
	}
	if !ok {
		e.uciRevert(ctx)
		e.Warn("UCI config_path 或受管策略开关写入失败，触发回滚")
		return false
	}
	if !e.dashboardPassword(ctx, dpw) {
		return false
	}
	if !e.uci(ctx, nil, "commit", "openclash") {
		e.uciRevert(ctx)
		e.Warn("UCI commit openclash 失败，触发回滚")
		return false
	}
	e.Log("已锁定 25 项受管 openclash.config UCI 策略并完成单次 commit openclash（smart/core_type/端口/认证/ACL 保持原值）")
	return true
}

// dashboardPassword ports homenet 2621-2642: only an empty/"0" value is
// initialised from secrets.yaml (via `uci batch` stdin, never argv).
func (e *Engine) dashboardPassword(ctx context.Context, existing string) bool {
	if existing != "" && existing != "0" {
		e.Log("保留设备现有 UCI dashboard_password（未覆盖）")
		return true
	}
	if !isFile(e.Env.SecretsFile) {
		return true
	}
	sec := policy.ControllerSecret(e.Env.SecretsFile)
	if sec != "" && !e.uci(ctx, []byte("set openclash.config.dashboard_password="+sec+"\n"), "batch") {
		e.uciRevert(ctx)
		e.Warn("初始化 UCI dashboard_password 失败，触发回滚")
		return false
	}
	e.Log("检测到未配置 UCI dashboard_password，已静默初始化（与 secrets.yaml 一致）")
	return true
}
