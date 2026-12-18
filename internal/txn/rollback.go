package txn

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Rollback ports cmd_rollback (homenet:2970-3054). Selection order:
// pending → tx-state.json → last → newest snapshot. An explicitly named
// snapshot that is missing or fails verification is an error and never falls
// back to any other snapshot (F-13).
func (e *Engine) Rollback(ctx context.Context, explicit string) int {
	e.Log("=== [rollback] 统一事务锁 -> 严格快照选择 -> 清单完整性校验 -> 原子恢复重载 ===")
	if !e.DryRun && !e.acquireLock() {
		return ExitErr
	}
	unfinished := e.hasMarker("pending") || e.hasMarker("tx-state.json")
	var snap string
	if explicit != "" {
		snap = explicit
		if !strings.Contains(explicit, "/") {
			snap = e.backup(explicit)
		}
		if !isFile(snap) {
			return e.fail("显式指定的快照不存在（拒绝静默回退至其他快照）: " + explicit)
		}
		// Entry name gate (shared with task_start_rollback): runs before any
		// verification or restore; the existence check above is a read-only
		// stat kept first for bash message parity.
		if !platform.RollbackSnapshotNameOK(filepath.Base(explicit)) {
			return e.fail("显式指定的快照名称非法（拒绝静默回退至其他快照）: " + strconv.Quote(explicit))
		}
		if !e.verifyArchive(snap) {
			return e.fail("显式指定的快照未通过安全与受管清单校验（拒绝静默回退至其他快照）: " + explicit)
		}
	} else {
		var code int
		var done bool
		if snap, code, done = e.selectImplicit(unfinished); done {
			return code
		}
	}
	if !e.pinRestore(filepath.Base(snap)) {
		if unfinished {
			return ExitRestoreF
		}
		return ExitErr
	}
	if e.DryRun {
		e.Log("[dry-run] 计划执行: 安全恢复受管清单路径 -> 清理 cache.db/残余临时文件与断链 -> " + e.Env.NetworkInit + " reload -> " + e.Env.OpenClashInit + " start -> 健康核验")
		return ExitOK
	}
	e.Log("正在执行安全快照恢复: " + snap)
	if !e.restoreSnapshot(ctx, snap) {
		e.Warn("RESTORE_FAILED: 快照恢复或服务重载健康核验失败，保留 pending 标记供重试！")
		return ExitRestoreF
	}
	record := e.backup(filepath.Base(snap) + ".applied.json")
	if isFile(record) && compiler.RestoreAppliedRecord(e.v4Staging(), e.liveCfg(), record) != nil {
		e.Warn("已恢复配置，但无法核对对应的代际记录，请检查加载状态")
	}
	e.finishMarkers("")
	e.Log("RESTORED: 快照恢复与服务重载及健康核验全部完成。")
	return ExitOK
}

// The engine lock covers selection through cleanup. A retry must name the
// same target as every existing journal, even with an explicit CLI argument.
func (e *Engine) pinRestore(ref string) bool {
	pending := e.backup("pending")
	present := e.hasMarker("pending")
	if present && markerRef(pending) != ref || e.hasMarker("tx-state.json") && e.txStateSnapshot() != ref {
		e.Err("恢复目标与未完成事务不符，请核对 pending 和 tx-state.json，仅重试原目标。撤销接管请使用 homenet adopt restore")
		return false
	}
	if !present && !e.DryRun && writeMarker(pending, ref) != nil {
		e.Err("无法登记恢复目标，请检查备份目录和可用空间（未停服）")
		return false
	}
	return true
}

// finishMarkers promotes the already synced pending reference on commit, or
// removes it after a verified restore. Retire tx-state first: until both steps
// succeed pending must still outrank any older last during implicit rollback.
func (e *Engine) finishMarkers(next string) {
	pending := e.backup("pending")
	if next != "" {
		b, err := platform.ReadRegularFile(pending, 256)
		if err != nil || string(b) != next+"\n" {
			e.RollbackIssue = "snapshot"
			e.Warn("回滚标记异常，请核对快照 " + next)
			return
		}
	}
	if !removeMarker(e.backup("tx-state.json")) {
		e.RollbackIssue = "cleanup"
	} else if next != "" {
		if os.Rename(pending, e.backup("last")) != nil {
			e.RollbackIssue = "snapshot"
			e.Warn("回滚点登记失败，请核对快照 " + next)
			return
		}
	} else if !removeMarker(pending) {
		e.RollbackIssue = "cleanup"
	}
	dir, err := os.Open(e.Env.BackupDir)
	if err == nil {
		err = dir.Sync()
		dir.Close()
	}
	if err != nil || e.RollbackIssue != "" {
		e.RollbackIssue = "cleanup"
		e.Warn("事务标记清理未完成，请检查备份目录")
	}
}

func removeMarker(path string) bool {
	st, err := os.Lstat(path)
	return os.IsNotExist(err) || err == nil && st.Mode().IsRegular() && os.Remove(path) == nil
}

// selectImplicit returns (snapshot, exitCode, done). done=true means the
// command already finished with exitCode.
func (e *Engine) selectImplicit(unfinished bool) (string, int, bool) {
	var snap string
	switch {
	case e.hasMarker("pending"):
		ref := markerRef(e.backup("pending"))
		if strings.HasPrefix(ref, "adopt-") {
			e.Err("接管事务未完成，请使用 homenet adopt restore 重试")
			return "", ExitRestoreF, true
		}
		if !e.validRef(ref) {
			e.Warn("RESTORE_FAILED: pending 标记引用无效或快照缺失 (" + ref + ")，拒绝静默跳过！")
			return "", ExitRestoreF, true
		}
		snap = e.backup(ref)
	case e.hasMarker("tx-state.json"):
		ref := e.txStateSnapshot()
		if !e.validRef(ref) {
			e.Warn("RESTORE_FAILED: tx-state.json 引用无效或快照缺失 (" + ref + ")，拒绝静默跳过！")
			return "", ExitRestoreF, true
		}
		snap = e.backup(ref)
	case e.hasMarker("last"):
		ref := markerRef(e.backup("last"))
		if !e.validRef(ref) {
			return "", e.fail("last 标记引用无效或快照缺失 (" + ref + ")，拒绝静默跳过！"), true
		}
		snap = e.backup(ref)
	default:
		// v2.4.0: no marker names a snapshot: the newest one that has its checksum
		// (an archive published without one is skipped, never restored unverified)
		for _, f := range e.snapshotsNewestFirst() {
			if isFile(f.path + ".sha256") {
				snap = f.path
				break
			}
		}
	}
	if snap == "" || !isFile(snap) {
		if e.DryRun {
			e.Log("[dry-run] 未在 " + e.Env.BackupDir + " 检测到现有快照文件；实际恢复时将强制校验目录边界、SHA256 与受管清单完整性（仅允许 etc/config 与 etc/openclash）。")
			return "", ExitOK, true
		}
		return "", e.fail("未在 " + e.Env.BackupDir + " 找到可用快照文件"), true
	}
	if !e.verifyArchive(snap) {
		if unfinished {
			e.Warn("RESTORE_FAILED: 未完成事务快照校验失败，保留 pending 标记供人工排查！")
			return "", ExitRestoreF, true
		}
		return "", e.fail("快照校验失败，拒绝恢复并已保持现网原样: " + snap), true
	}
	return snap, 0, false
}
