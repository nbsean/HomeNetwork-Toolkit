package txn

import (
	"os"
	"path/filepath"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// The decompression-bomb limits and the streaming guard live in
// internal/policy (PR-G4, ruling C4-a.2: one implementation shared with
// `__engine safe-restore`); txn keeps only the location/type checks.

var errGuardFormat = "快照安全预检失败，拒绝恢复（现网未改动）: %s"

// guardSnapshot is the native pre-restore check: the snapshot must be a
// regular non-symlink file directly inside BACKUP_DIR and pass
// policy.GuardStream. It does not check the name (bash/Python do not either;
// the rollback entry does, via platform.RollbackSnapshotNameOK). "" = pass;
// otherwise the rejection reason.
func (e *Engine) guardSnapshot(snap string) string {
	li, err := os.Lstat(snap)
	if err != nil {
		return "快照文件不存在: " + snap
	}
	if li.Mode()&os.ModeSymlink != 0 || !li.Mode().IsRegular() {
		return "拒绝符号链接或非普通文件快照: " + snap
	}
	bd, err1 := filepath.EvalSymlinks(e.Env.BackupDir)
	dir, err2 := filepath.EvalSymlinks(filepath.Dir(snap))
	if err1 != nil || err2 != nil || bd != dir {
		return "拒绝恢复备份目录之外的归档: " + snap
	}
	want, ok := policy.ReadSidecarSHA(snap + ".sha256")
	if !ok {
		return "缺少或无效的 SHA256 校验文件: " + snap + ".sha256"
	}
	f, err := os.Open(snap)
	if err != nil {
		return "无法打开快照: " + snap
	}
	defer f.Close()
	_, reason := policy.GuardStream(f, want, policy.MaxRestoreDecompressedBytes, policy.MaxRestoreMembers)
	return reason
}
