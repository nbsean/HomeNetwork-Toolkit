package policy

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// restoreTxn is the Phase A/B journal of one real safe-restore: staged temp
// files, captured undo records, applied undo order and created directories.
// Field semantics and every ordering below are identical to the single-body
// reference port; only the code layout changed.
type restoreTxn struct {
	c        *safeRestoreCtx
	pid      int
	staging  string
	realRoot string
	manifest *managedSnapshot

	stagedOps           []stagedOp
	createdTempFiles    []string
	undoFiles           []string
	appliedUndo         []appliedUndo
	createdDirs         []string
	createdDirSet       map[string]bool
	absentUnlinks       []appliedUndo
	preserveUndoBackups bool
	committed           bool
	stageErr            error
}

// writeErr records a Phase A exception. Like the reference (the outer
// `except` at secrets-engine.py:2583 runs after the `finally` at :2538), the
// generic "恢复写入异常" line is written by abortStage only after cleanup.
func (tx *restoreTxn) writeErr(err error) bool {
	tx.stageErr = err
	return false
}

// abortStage handles a Phase A failure exactly like the reference's
// `finally` (secrets-engine.py:2538-2582): remove every .restore.* temp and
// .prerestore.* backup this run created and the directories it created
// (deepest first; a non-empty one is kept with CREATED_DIR_RETAINED). Live
// files were not touched in Phase A, and cleanup never removes anything this
// run did not create. Cleanup problems are only warnings and never replace
// the original Phase A error, which is reported last (TYPE_CONFLICT was
// already reported before cleanup, as the reference does).
func (tx *restoreTxn) abortStage() int {
	tx.cleanup()
	if tx.stageErr != nil {
		tx.c.errf("[safe-restore][ERR] 恢复写入异常: %v", tx.stageErr)
	}
	return 1
}

// stageAll is Phase A (zero live changes). A false return means the failure
// was recorded (stageErr) or already reported (TYPE_CONFLICT); the caller
// must then call abortStage, which runs the transaction cleanup.
func (tx *restoreTxn) stageAll(sortedDirs, sortedNonDirs []tarMember) bool {
	if err := tx.ensureDirTracked(tx.realRoot, 0o755); err != nil {
		return tx.writeErr(err)
	}
	for _, m := range sortedDirs {
		normName := pyNormpath(m.name)
		dirMode := os.FileMode(0o755)
		if normName == "etc/openclash/sec_providers" {
			dirMode = 0o700
		}
		if err := tx.ensureDirTracked(filepath.Join(tx.realRoot, filepath.FromSlash(normName)), dirMode); err != nil {
			return tx.writeErr(err)
		}
	}
	for _, m := range sortedNonDirs {
		if !tx.stageNonDir(m) {
			return false
		}
	}
	return tx.captureAbsentTargets()
}

func (tx *restoreTxn) ensureDirTracked(targetDir string, leafMode os.FileMode) error {
	absTarget, aerr := filepath.Abs(targetDir)
	if aerr != nil {
		absTarget = targetDir
	}
	var missing []string
	cur := absTarget
	for cur != "" && !lexists(cur) {
		missing = append(missing, cur)
		nxt := filepath.Dir(cur)
		if nxt == cur {
			break
		}
		cur = nxt
	}
	for idx := len(missing) - 1; idx >= 0; idx-- {
		dpath := missing[idx]
		dmode := os.FileMode(0o755)
		if idx == 0 {
			dmode = leafMode
		}
		if merr := os.Mkdir(dpath, dmode); merr != nil {
			if os.IsExist(merr) {
				st, lerr := os.Lstat(dpath)
				if lerr != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
					return merr
				}
				continue
			}
			return merr
		}
		if !tx.createdDirSet[dpath] {
			tx.createdDirSet[dpath] = true
			tx.createdDirs = append(tx.createdDirs, dpath)
		}
	}
	return nil
}

// captureUndo snapshots dstPath before it is replaced.
func (tx *restoreTxn) captureUndo(dstPath string) (undoRecord, error) {
	st, err := os.Lstat(dstPath)
	if err == nil && st.Mode()&os.ModeSymlink != 0 {
		tgt, rerr := os.Readlink(dstPath)
		if rerr != nil {
			return undoRecord{}, rerr
		}
		return undoRecord{kind: "symlink", value: tgt}, nil
	}
	if err == nil && st.Mode().IsRegular() {
		return tx.captureFileUndo(dstPath, st.Mode().Perm())
	}
	return undoRecord{kind: "absent"}, nil
}

// captureFileUndo copies a regular file to a .prerestore backup, temporarily
// adding owner-read when the file is unreadable. Like the reference `finally`
// (secrets-engine.py:2373-2382), every return after a successful temporary
// chmod first restores the recorded original mode (F-2).
func (tx *restoreTxn) captureFileUndo(dstPath string, oldMode os.FileMode) (undoRecord, error) {
	bakPath := fmt.Sprintf("%s.prerestore.%d.%s", dstPath, tx.pid, randHex(4))
	in, oerr := fsOpen(dstPath)
	needRestoreMode := false
	if oerr != nil && os.IsPermission(oerr) {
		if oldMode&0o400 == 0 {
			if cerr := fsChmod(dstPath, oldMode|0o400); cerr == nil {
				needRestoreMode = true
				in, oerr = fsOpen(dstPath)
			}
		}
	}
	if oerr != nil {
		if needRestoreMode {
			return undoRecord{}, restoreTempReadMode(dstPath, oldMode, oerr)
		}
		return undoRecord{}, oerr
	}
	tx.undoFiles = append(tx.undoFiles, bakPath)
	out, berr := fsOpenFile(bakPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if berr != nil {
		in.Close()
		if needRestoreMode {
			return undoRecord{}, restoreTempReadMode(dstPath, oldMode, berr)
		}
		return undoRecord{}, berr
	}
	_, cerr := io.Copy(out, in)
	if cerr == nil {
		cerr = fsSync(out)
	}
	out.Close()
	in.Close()
	if needRestoreMode {
		if merr := restoreTempReadMode(dstPath, oldMode, cerr); merr != nil {
			return undoRecord{}, merr
		}
	}
	if cerr != nil {
		return undoRecord{}, cerr
	}
	if err := fsChmod(bakPath, 0o600); err != nil {
		return undoRecord{}, err
	}
	return undoRecord{kind: "file", value: bakPath, mode: oldMode, hasMode: true}, nil
}

// restoreTempReadMode undoes captureFileUndo's temporary owner-read chmod.
// A restore failure never masks the primary error: the result is the primary
// error first, then the restore failure (the reference raises only the latter).
func restoreTempReadMode(dstPath string, oldMode os.FileMode, primary error) error {
	merr := fsChmod(dstPath, oldMode)
	if merr == nil {
		return primary
	}
	rerr := fmt.Errorf("恢复临时提权后的文件原权限失败 (%s -> %s): %v", dstPath, pyOctMode(oldMode), merr)
	if primary == nil {
		return rerr
	}
	return fmt.Errorf("%w; %v", primary, rerr)
}

// stageNonDir writes one file/symlink next to its destination as .restore.*
// and captures the live undo record.
func (tx *restoreTxn) stageNonDir(m tarMember) bool {
	normName := pyNormpath(m.name)
	srcItem := filepath.Join(tx.staging, filepath.FromSlash(normName))
	dstItem := filepath.Join(tx.realRoot, filepath.FromSlash(normName))
	if err := tx.ensureDirTracked(filepath.Dir(dstItem), 0o755); err != nil {
		return tx.writeErr(err)
	}
	if st, lerr := os.Lstat(dstItem); lerr == nil && st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
		tx.c.errf("[safe-restore][ERR] TYPE_CONFLICT: 无法用归档条目覆盖现有目录: %s", dstItem)
		return false
	}
	tmp := fmt.Sprintf("%s.restore.%d.%s", dstItem, tx.pid, randHex(4))
	tx.createdTempFiles = append(tx.createdTempFiles, tmp)
	op := stagedOp{tmp: tmp, dst: dstItem}
	if m.isSym() {
		if err := os.Symlink(m.linkname, tmp); err != nil {
			return tx.writeErr(err)
		}
		op.isSym = true
	} else {
		mode, err := writeStagedFile(srcItem, tmp, normName, m.mode)
		if err != nil {
			return tx.writeErr(err)
		}
		op.mode, op.hasMode = mode, true
	}
	undo, uerr := tx.captureUndo(dstItem)
	if uerr != nil {
		return tx.writeErr(uerr)
	}
	op.undo = undo
	tx.stagedOps = append(tx.stagedOps, op)
	return true
}

// writeStagedFile copies srcItem to tmpDst (fsynced) and applies the restore
// mode policy: credentials/config dirs are clamped to owner-only bits.
func writeStagedFile(srcItem, tmpDst, normName string, rawMode int64) (os.FileMode, error) {
	src, oerr := fsOpen(srcItem)
	if oerr != nil {
		return 0, oerr
	}
	out, cerr := fsOpenFile(tmpDst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if cerr != nil {
		src.Close()
		return 0, cerr
	}
	_, cpErr := io.Copy(out, src)
	if cpErr == nil {
		cpErr = fsSync(out)
	}
	out.Close()
	src.Close()
	if cpErr != nil {
		return 0, cpErr
	}
	mode := os.FileMode(rawMode & 0o777)
	if strings.HasPrefix(normName, "etc/openclash/sec_providers/") || strings.HasPrefix(normName, "etc/openclash/config/") {
		if mode&0o600 != 0 {
			mode = mode & 0o600
		} else {
			mode = 0o600
		}
	}
	if mode == 0 {
		mode = 0o600
	}
	if err := fsChmod(tmpDst, mode); err != nil {
		return 0, err
	}
	return mode, nil
}

// captureAbsentTargets records undo for managed targets that were absent at
// snapshot time and now exist as a file or symlink (they will be unlinked).
func (tx *restoreTxn) captureAbsentTargets() bool {
	if tx.manifest == nil {
		return true
	}
	for _, tgt := range tx.manifest.targets {
		if !tgt.stateAbsent() {
			continue
		}
		absTgt := filepath.Join(tx.realRoot, filepath.FromSlash(tgt.rel))
		if st, lerr := os.Lstat(absTgt); lerr == nil && (st.Mode()&os.ModeSymlink != 0 || !st.IsDir()) {
			undo, uerr := tx.captureUndo(absTgt)
			if uerr != nil {
				return tx.writeErr(uerr)
			}
			tx.absentUnlinks = append(tx.absentUnlinks, appliedUndoItem(absTgt, undo))
		}
	}
	return true
}

// commit is Phase B: rename staged temps, unlink absent targets, clamp the
// sec_providers modes and run the final consistency verification.
func (tx *restoreTxn) commit() error {
	for _, op := range tx.stagedOps {
		if !op.isSym && op.hasMode {
			if err := fsChmod(op.tmp, op.mode); err != nil {
				return err
			}
		}
		if err := fsRename(op.tmp, op.dst); err != nil {
			return err
		}
		tx.appliedUndo = append(tx.appliedUndo, appliedUndoItem(op.dst, op.undo))
	}
	for _, item := range tx.absentUnlinks {
		if lexists(item.dst) {
			if err := fsRemove(item.dst); err != nil {
				return err
			}
		}
		tx.appliedUndo = append(tx.appliedUndo, appliedUndoItem(item.dst, item.undo))
	}
	if err := tx.clampSecProviders(); err != nil {
		return err
	}
	if tx.manifest == nil {
		return nil
	}
	return verifyRestoredManifest(tx.realRoot, tx.manifest)
}

// clampSecProviders forces sec_providers to 0700 and its regular files to
// 0600, journaling each old mode for rollback.
func (tx *restoreTxn) clampSecProviders() error {
	tempRuntime := map[string]bool{}
	for _, u := range tx.undoFiles {
		tempRuntime[u] = true
	}
	for _, op := range tx.stagedOps {
		tempRuntime[op.tmp] = true
	}
	secDirAbs := filepath.Join(tx.realRoot, "etc", "openclash", "sec_providers")
	st, err := os.Lstat(secDirAbs)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	oldDirMode := st.Mode().Perm()
	if err := fsChmod(secDirAbs, 0o700); err != nil {
		return err
	}
	tx.appliedUndo = append(tx.appliedUndo, appliedUndoItem(secDirAbs, undoRecord{kind: "mode", mode: oldDirMode, hasMode: true}))
	names, derr := sortedDirNames(secDirAbs)
	if derr != nil {
		return derr
	}
	for _, fn := range names {
		fp := filepath.Join(secDirAbs, fn)
		if tempRuntime[fp] || isExcludedRuntimePath(fn) {
			continue
		}
		if fst, ferr := os.Lstat(fp); ferr == nil && fst.Mode().IsRegular() && fst.Mode()&os.ModeSymlink == 0 {
			oldFpMode := fst.Mode().Perm()
			if err := fsChmod(fp, 0o600); err != nil {
				return err
			}
			tx.appliedUndo = append(tx.appliedUndo, appliedUndoItem(fp, undoRecord{kind: "mode", mode: oldFpMode, hasMode: true}))
		}
	}
	return nil
}

// sortedDirNames mirrors sorted(os.listdir(path)).
func sortedDirNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

// verifyRestoredManifest is the post-commit final check against the manifest.
func verifyRestoredManifest(realRoot string, manifest *managedSnapshot) error {
	for _, ent := range manifest.entries {
		absP := filepath.Join(realRoot, filepath.FromSlash(ent.ep))
		typeRaw, _ := ent.obj.raw("type")
		switch pyStrOfRaw(typeRaw) {
		case "file":
			shaRaw, hasSHA := ent.obj.raw("sha256")
			wantSHA, shaOK := rawJSONString(shaRaw)
			if !hasSHA || !shaOK {
				return fmt.Errorf("'sha256'")
			}
			sum, serr := SHA256File(absP)
			st, lerr := os.Lstat(absP)
			if serr != nil || lerr != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 || sum != wantSHA {
				return fmt.Errorf("恢复后文件一致性终验失败: %s", ent.ep)
			}
		case "symlink":
			linkRaw, hasLink := ent.obj.raw("linkname")
			wantLink, linkOK := rawJSONString(linkRaw)
			st, lerr := os.Lstat(absP)
			if !hasLink || !linkOK || lerr != nil || st.Mode()&os.ModeSymlink == 0 {
				return fmt.Errorf("恢复后软链接终验失败: %s", ent.ep)
			}
			readLink, rerr := os.Readlink(absP)
			if rerr != nil || readLink != wantLink {
				return fmt.Errorf("恢复后软链接终验失败: %s", ent.ep)
			}
		}
	}
	for _, tgt := range manifest.targets {
		if tgt.stateAbsent() && lexists(filepath.Join(realRoot, filepath.FromSlash(tgt.rel))) {
			return fmt.Errorf("新增受管文件撤销终验失败: %s", tgt.rel)
		}
	}
	return nil
}

// rollbackApplied replays the applied undo journal in reverse order.
func (tx *restoreTxn) rollbackApplied() (bool, []string) {
	var rbErrs []string
	for i := len(tx.appliedUndo) - 1; i >= 0; i-- {
		item := tx.appliedUndo[i]
		var rerr error
		switch item.undo.kind {
		case "file":
			rerr = atomicRestoreFromBackup(item.undo.value, item.dst, item.undo.mode, "prerestore.rb")
		case "symlink":
			rerr = atomicSymlink(item.undo.value, item.dst)
		case "absent":
			if lexists(item.dst) {
				rerr = fsRemove(item.dst)
			}
		case "mode":
			if st, err := os.Lstat(item.dst); err == nil && st.Mode()&os.ModeSymlink == 0 && item.undo.hasMode {
				rerr = fsChmod(item.dst, item.undo.mode)
			}
		}
		if rerr != nil {
			rbErrs = append(rbErrs, fmt.Sprintf("%s: %v", item.dst, rerr))
		}
	}
	return len(rbErrs) == 0, rbErrs
}

// abort handles a Phase B failure: roll back, report, then clean up (the
// .prerestore copies are preserved when the rollback itself failed).
func (tx *restoreTxn) abort(commitErr error) int {
	rbOK, rbErrs := tx.rollbackApplied()
	if !rbOK {
		tx.preserveUndoBackups = true
		tx.c.errf("[safe-restore][ERR] ROLLBACK_FAILED: 多文件恢复失败(%v)且回滚恢复副本失败(%s)，已完整保留 .prerestore.* 副本供人工介入！", commitErr, strings.Join(rbErrs, "; "))
		tx.cleanup()
		return 1
	}
	tx.c.errf("[safe-restore][ERR] 多文件恢复中途失败，已回退至恢复前同一代: %v", commitErr)
	tx.cleanup()
	return 1
}

// postCommitCleanup drops the stale cache.db and dangling rule_provider
// symlinks; failures only warn because the restore is already committed.
func (tx *restoreTxn) postCommitCleanup() {
	cacheDB := filepath.Join(tx.realRoot, "etc", "openclash", "cache.db")
	if st, err := os.Lstat(cacheDB); err == nil && (st.Mode()&os.ModeSymlink != 0 || !st.IsDir()) {
		if rerr := fsRemove(cacheDB); rerr != nil {
			tx.c.errf("[safe-restore][WARN] POST_COMMIT_CLEANUP_WARN: 清理旧缓存失败（恢复已提交）: %s: %v", cacheDB, rerr)
		}
	}
	ruleDirAbs := filepath.Join(tx.realRoot, "etc", "openclash", "rule_provider")
	st, err := os.Lstat(ruleDirAbs)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return
	}
	names, derr := sortedDirNames(ruleDirAbs)
	if derr != nil {
		tx.c.errf("[safe-restore][WARN] POST_COMMIT_CLEANUP_WARN: 扫描 rule_provider 失败（恢复已提交）: %s: %v", ruleDirAbs, derr)
		return
	}
	for _, fn := range names {
		fp := filepath.Join(ruleDirAbs, fn)
		lst, lerr := os.Lstat(fp)
		_, statErr := os.Stat(fp)
		if lerr == nil && lst.Mode()&os.ModeSymlink != 0 && statErr != nil {
			if rerr := fsRemove(fp); rerr != nil {
				tx.c.errf("[safe-restore][WARN] POST_COMMIT_CLEANUP_WARN: 清理断链失败（恢复已提交）: %s: %v", fp, rerr)
			}
		}
	}
}

// cleanup removes temps, undo backups (unless preserved), committed partial
// runtime files, and — only when not committed — the directories this run
// created (deepest first, later-created first at equal depth).
func (tx *restoreTxn) cleanup() {
	cands := append([]string{}, tx.createdTempFiles...)
	for _, op := range tx.stagedOps {
		found := false
		for _, t := range cands {
			if t == op.tmp {
				found = true
				break
			}
		}
		if !found {
			cands = append(cands, op.tmp)
		}
	}
	for _, tmp := range cands {
		if lexists(tmp) {
			_ = fsRemove(tmp)
		}
	}
	if !tx.preserveUndoBackups {
		for _, ubak := range tx.undoFiles {
			if lexists(ubak) {
				_ = fsRemove(ubak)
			}
		}
		if tx.committed {
			for _, subRel := range []string{
				"etc/config",
				"etc/openclash",
				"etc/openclash/config",
				"etc/openclash/sec_providers",
				"etc/openclash/rule_provider",
			} {
				cleanPartialFilesInDir(filepath.Join(tx.realRoot, filepath.FromSlash(subRel)))
			}
		}
	}
	if !tx.committed && len(tx.createdDirs) > 0 {
		tx.removeCreatedDirs()
	}
}

func (tx *restoreTxn) removeCreatedDirs() {
	idxed := make([]int, len(tx.createdDirs))
	for i := range idxed {
		idxed[i] = i
	}
	depth := func(p string) int { return len(strings.Split(filepath.Clean(p), string(filepath.Separator))) }
	sort.SliceStable(idxed, func(a, b int) bool {
		da, db := depth(tx.createdDirs[idxed[a]]), depth(tx.createdDirs[idxed[b]])
		if da != db {
			return da > db
		}
		return idxed[a] > idxed[b]
	})
	for _, i := range idxed {
		dpath := tx.createdDirs[i]
		st, lerr := os.Lstat(dpath)
		if lerr == nil && st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
			if rerr := fsRemove(dpath); rerr != nil {
				tx.c.errf("[safe-restore][WARN] CREATED_DIR_RETAINED: 无法撤销本次新建目录（可能存在非预期内容），已保留目录: %s: %v", dpath, rerr)
			}
		}
	}
}
