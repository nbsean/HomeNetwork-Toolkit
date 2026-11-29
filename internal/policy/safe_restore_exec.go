package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// --- real restore -----------------------------------------------------------

type undoRecord struct {
	kind    string // file, symlink, absent, mode
	value   string
	mode    os.FileMode
	hasMode bool
}

type appliedUndo struct {
	dst  string
	undo undoRecord
}

type stagedOp struct {
	tmp     string
	dst     string
	mode    os.FileMode
	hasMode bool
	isSym   bool
	undo    undoRecord
}

// realRestore mirrors the real (non dry-run) branch of cmd_safe_restore:
// isolated pre-extraction, read-only target pre-checks, Phase A staging with
// undo capture, Phase B atomic commit + final verification, and rollback on
// any commit failure. Returns before Phase A leave the live tree untouched;
// a Phase A failure runs the same cleanup as the reference's `finally`.
func (c *safeRestoreCtx) realRestore(realBdir, realArch, restoreRoot string, manifest *managedSnapshot, payload []tarMember, order []string, archiveInfo map[string]tarMember, needsNetworkReload bool) int {
	pid := os.Getpid()
	staging := filepath.Join(realBdir, fmt.Sprintf("%s%d.%s", restoreStagePrefix, pid, randHex(4)))
	if err := os.Mkdir(staging, 0o700); err != nil {
		c.errf("[safe-restore][ERR] 恢复写入异常: %v", err)
		return 1
	}
	defer os.RemoveAll(staging)

	// 1. isolated pre-extraction with per-file SHA256 verification.
	if !c.extractToStaging(realArch, staging, manifest) {
		return 1
	}
	realRoot := pyRealpath(restoreRoot)
	sortedDirs, sortedNonDirs := sortPayload(payload)
	if !c.precheckRestoreTargets(realRoot, sortedDirs, sortedNonDirs, manifest) {
		return 1
	}

	// Phase A/B: staged temp files plus undo capture, then atomic commit.
	tx := &restoreTxn{c: c, pid: pid, staging: staging, realRoot: realRoot, manifest: manifest, createdDirSet: map[string]bool{}}
	if !tx.stageAll(sortedDirs, sortedNonDirs) {
		return tx.abortStage()
	}
	if commitErr := tx.commit(); commitErr != nil {
		return tx.abort(commitErr)
	}
	tx.committed = true
	tx.postCommitCleanup()
	tx.cleanup()
	return 0
}

// extractToStaging pre-extracts the archive (manifest member excluded) into
// the private staging dir; false means the error line was already written.
func (c *safeRestoreCtx) extractToStaging(realArch, staging string, manifest *managedSnapshot) bool {
	manifestByPath := map[string]manifestEntry{}
	if manifest != nil {
		for _, ent := range manifest.entries {
			manifestByPath[ent.ep] = ent
		}
	}
	arch, err := openTarArchive(realArch)
	if err != nil {
		c.errf("[safe-restore][ERR] 恢复写入异常: %v", err)
		return false
	}
	extractErr := extractArchiveMembers(arch, staging, manifest != nil, manifestByPath)
	arch.Close()
	if extractErr != nil {
		if msg, ok := strings.CutPrefix(extractErr.Error(), "SHA_MISMATCH:"); ok {
			c.errf("[safe-restore][ERR] 归档成员内容摘要不匹配（文件损坏）: %s", msg)
			return false
		}
		c.errf("[safe-restore][ERR] 恢复写入异常: %v", extractErr)
		return false
	}
	return true
}

func extractArchiveMembers(arch *tarArchive, staging string, verify bool, byPath map[string]manifestEntry) error {
	for {
		hdr, rerr := arch.tr.Next()
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return bombError(rerr)
		}
		if hdr.Name == manifestMemberName {
			continue
		}
		m := tarMember{name: hdr.Name, typeflag: hdr.Typeflag, size: hdr.Size, mode: hdr.Mode, linkname: hdr.Linkname}
		if err := extractOneMember(arch.tr, m, staging, verify, byPath); err != nil {
			return err
		}
	}
}

func extractOneMember(r io.Reader, m tarMember, staging string, verify bool, byPath map[string]manifestEntry) error {
	normName := pyNormpath(m.name)
	dest := filepath.Join(staging, filepath.FromSlash(normName))
	switch {
	case m.isDir():
		return os.MkdirAll(dest, 0o755)
	case m.isFile():
		return extractFileMember(r, m, normName, dest, verify, byPath)
	case m.isSym():
		return replaceWithLink(dest, func() error { return os.Symlink(m.linkname, dest) })
	case m.isLink():
		linkSrc := filepath.Join(staging, filepath.FromSlash(pyNormpath(m.linkname)))
		return replaceWithLink(dest, func() error { return os.Link(linkSrc, dest) })
	}
	return nil
}

// replaceWithLink creates dest's parent, removes any existing dest entry and
// then runs mk (symlink or hard link creation).
func replaceWithLink(dest string, mk func() error) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	if lexists(dest) {
		if err := os.Remove(dest); err != nil {
			return err
		}
	}
	return mk()
}

func extractFileMember(r io.Reader, m tarMember, normName, dest string, verify bool, byPath map[string]manifestEntry) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	out, oerr := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if oerr != nil {
		return oerr
	}
	h := sha256.New()
	_, cerr := io.Copy(io.MultiWriter(out, h), r)
	if cerr != nil {
		out.Close()
		return cerr
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Chmod(dest, os.FileMode(m.mode&0o777)); err != nil {
		return err
	}
	if verify {
		expRaw, hasSHA := byPath[normName].obj.raw("sha256")
		expSHA, shaOK := rawJSONString(expRaw)
		if !hasSHA || !shaOK || hex.EncodeToString(h.Sum(nil)) != expSHA {
			return fmt.Errorf("SHA_MISMATCH:%s", normName)
		}
	}
	return nil
}

// precheckRestoreTargets runs every read-only escape / type-conflict check
// before the first write to the restore root.
func (c *safeRestoreCtx) precheckRestoreTargets(realRoot string, dirs, nonDirs []tarMember, manifest *managedSnapshot) bool {
	for _, m := range append(append([]tarMember{}, dirs...), nonDirs...) {
		if err := assertNoEscapingParentSymlink(realRoot, pyNormpath(m.name)); err != nil {
			c.errf("[safe-restore][ERR] 恢复写入异常: %v", err)
			return false
		}
	}
	for _, check := range []func() string{
		func() string { return dirTypeConflict(realRoot, dirs) },
		func() string { return nonDirTypeConflict(realRoot, nonDirs) },
		func() string { return absentTargetConflict(realRoot, manifest) },
	} {
		if msg := check(); msg != "" {
			c.errf("%s", msg)
			return false
		}
	}
	return true
}

func dirTypeConflict(realRoot string, dirs []tarMember) string {
	for _, m := range dirs {
		dstDir := filepath.Join(realRoot, filepath.FromSlash(pyNormpath(m.name)))
		st, lerr := os.Lstat(dstDir)
		if lerr == nil && (st.Mode()&os.ModeSymlink != 0 || !st.IsDir()) {
			return fmt.Sprintf("[safe-restore][ERR] TYPE_CONFLICT: 目标路径存在类型冲突（期望目录，现有软链接或非目录对象），已拒绝恢复且未改动磁盘: %s", dstDir)
		}
	}
	return ""
}

func nonDirTypeConflict(realRoot string, nonDirs []tarMember) string {
	for _, m := range nonDirs {
		normName := pyNormpath(m.name)
		if cur := firstNonDirParent(realRoot, normName); cur != "" {
			return fmt.Sprintf("[safe-restore][ERR] TYPE_CONFLICT: 目标父路径存在类型冲突（非目录对象阻断目录路径），已拒绝恢复且未改动磁盘: %s", cur)
		}
		dstItem := filepath.Join(realRoot, filepath.FromSlash(normName))
		st, lerr := os.Lstat(dstItem)
		if lerr == nil && st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
			return fmt.Sprintf("[safe-restore][ERR] TYPE_CONFLICT: 目标路径存在类型冲突（期望文件或符号链接，现有实体目录），已拒绝恢复且未改动磁盘: %s", dstItem)
		}
	}
	return ""
}

// firstNonDirParent returns the first existing parent component of normName
// under realRoot that is not a directory ("" when none).
func firstNonDirParent(realRoot, normName string) string {
	parts := strings.Split(normName, "/")
	if len(parts) > 0 {
		parts = parts[:len(parts)-1]
	}
	cur := realRoot
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		st, lerr := os.Lstat(cur)
		if lerr == nil && !st.IsDir() {
			return cur
		}
	}
	return ""
}

func absentTargetConflict(realRoot string, manifest *managedSnapshot) string {
	if manifest == nil {
		return ""
	}
	for _, tgt := range manifest.targets {
		if !tgt.stateAbsent() {
			continue
		}
		if err := assertNoEscapingParentSymlink(realRoot, tgt.rel); err != nil {
			return fmt.Sprintf("[safe-restore][ERR] 恢复写入异常: %v", err)
		}
		absTgt := filepath.Join(realRoot, filepath.FromSlash(tgt.rel))
		st, lerr := os.Lstat(absTgt)
		if lerr == nil && st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
			return fmt.Sprintf("[safe-restore][ERR] TYPE_CONFLICT: 待撤销受管目标存在类型冲突（现有实体目录），已拒绝恢复且未改动磁盘: %s", absTgt)
		}
	}
	return ""
}

func appliedUndoItem(dst string, undo undoRecord) appliedUndo {
	return appliedUndo{dst: dst, undo: undo}
}

func pyOctMode(mode os.FileMode) string {
	return "0o" + strconv.FormatInt(int64(mode.Perm()), 8)
}

// sortPayload mirrors sorted((normpath, m) for ...) for directories and
// non-directories separately; duplicate normalised names were rejected already.
func sortPayload(payload []tarMember) ([]tarMember, []tarMember) {
	dirs := make([]tarMember, 0)
	nonDirs := make([]tarMember, 0)
	for _, m := range payload {
		if m.isDir() {
			dirs = append(dirs, m)
		} else {
			nonDirs = append(nonDirs, m)
		}
	}
	key := func(m tarMember) string { return pyNormpath(m.name) }
	sort.SliceStable(dirs, func(i, j int) bool { return key(dirs[i]) < key(dirs[j]) })
	sort.SliceStable(nonDirs, func(i, j int) bool { return key(nonDirs[i]) < key(nonDirs[j]) })
	return dirs, nonDirs
}

func availableBytes(dir string) (int64, bool) {
	fs, err := platform.Statfs(dir)
	if err != nil {
		return 0, false
	}
	return int64(fs.AvailableBytes), true
}
