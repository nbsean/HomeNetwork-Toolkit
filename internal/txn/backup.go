package txn

import (
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// v2.0.0: `homenet backup list|verify|prune` (the former bash
// backup-manager.sh, same output lines, exit codes and protection rules).

// BackupList prints the snapshot list and the protected markers. A missing
// backup directory is not an error.
func (e *Engine) BackupList() int {
	if st, err := os.Stat(e.Env.BackupDir); err != nil || !st.IsDir() {
		e.Out("[backup-mgr] 备份目录尚不存在: " + e.Env.BackupDir + "\n")
		return ExitOK
	}
	e.Out("[backup-mgr] === 快照列表 (" + e.Env.BackupDir + ") ===\n")
	files := e.snapshotsNewestFirst()
	if len(files) == 0 {
		e.Out("[backup-mgr] 暂无快照文件\n")
	}
	for _, f := range files {
		st, err := os.Stat(f.path)
		if err != nil {
			continue
		}
		e.Out("  " + st.ModTime().UTC().Format(time.DateTime) + "  " + humanSize(st.Size()) + "  " + filepath.Base(f.path) + "\n")
	}
	for _, m := range []string{"pending", "last"} {
		if isFile(e.backup(m)) {
			e.Out("[backup-mgr] 受保护标记 [" + m + "] -> " + markerRef(e.backup(m)) + "\n")
		}
	}
	return ExitOK
}

// BackupVerify runs the SHA256 + archive safety review as a dry run
// (read-only); exit 1 on any rejection.
func (e *Engine) BackupVerify(archive string) int {
	if archive == "" {
		e.Err("[backup-mgr][ERR] verify 需要指定快照路径")
		return ExitErr
	}
	res := policySafeRestore(e.Env.BackupDir, archive, "/", true, false)
	e.passthrough([]byte(res.OutText), []byte(res.ErrText))
	if res.Code != 0 {
		return ExitErr
	}
	return ExitOK
}

// BackupPrune keeps the newest keep snapshots under the engine lock; the
// snapshots pending / last / the active one / tx-state.json name are never
// deleted (they count towards keep, as before).
func (e *Engine) BackupPrune(keep int) int {
	if keep < 1 {
		e.Err("[backup-mgr][ERR] --keep 必须为 >= 1 的整数")
		return ExitErr
	}
	if !e.acquireLock() {
		return ExitErr
	}
	if st, err := os.Stat(e.Env.BackupDir); err != nil || !st.IsDir() {
		e.Out("[backup-mgr] 备份目录不存在，无需清理\n")
		return ExitOK
	}
	files := e.snapshotsNewestFirst()
	if len(files) <= keep {
		e.Out("[backup-mgr] 当前共 " + strconv.Itoa(len(files)) + " 份快照（<= 保留数 " + strconv.Itoa(keep) + "），无需清理。\n")
		return ExitOK
	}
	protected := e.protectedRefs()
	for _, f := range files {
		if base := filepath.Base(f.path); protected[base] {
			e.Out("[backup-mgr] 受保护快照（pending/last 引用），跳过清理: " + base + "\n")
		}
	}
	code := ExitOK
	for _, f := range e.pruneList(keep) {
		if !removeSnapshot(f.path) {
			e.Err("[backup-mgr][ERR] 删除旧快照失败: " + f.path)
			code = ExitErr
			continue
		}
		e.Out("[backup-mgr] 已清理旧快照: " + f.path + "\n")
	}
	return code
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + "M"
	case n >= 1<<10:
		return strconv.FormatFloat(float64(n)/(1<<10), 'f', 1, 64) + "K"
	}
	return strconv.FormatInt(n, 10) + "B"
}
