package policy

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// create-snapshot: 1:1 port of cmd_create_snapshot. Only the managed whitelist
// (etc/config/openclash plus the five explicit managed targets) is archived;
// the archive is registered only after a full --require-manifest dry-run of
// safe-restore succeeds on the temporary archive.

type snapshotItem struct {
	rel  string
	abs  string
	kind string // file, symlink
	mode os.FileMode
	size int64
	sha  string
	link string
}

// snapshotJob accumulates the exact stderr text of one create-snapshot run.
type snapshotJob struct {
	stderr       strings.Builder
	realSnapRoot string
	realBdir     string
	minFreeMiB   int
}

func (j *snapshotJob) failf(format string, args ...any) Result {
	j.stderr.WriteString(fmt.Sprintf(format, args...) + "\n")
	return Result{ErrText: j.stderr.String(), Code: 1}
}

type dedupTarget struct {
	rel string
	abs string
}

// snapshotPaths are the temp and final archive/sidecar names of one run.
type snapshotPaths struct {
	finalBase, finalArch, finalSha, tmpArch, tmpSha string
}

func (p snapshotPaths) cleanupTemps() {
	for _, leftover := range []string{p.tmpArch, p.tmpSha} {
		if lexists(leftover) {
			_ = os.Remove(leftover)
		}
	}
}

func cmdCreateSnapshot(backupDir, snapRoot, openclashDir string, minFreeMiB int, targetCfg, landingFile, highRiskFile, ruleSymlink, secretsFile, restoreRoot string) Result {
	j := &snapshotJob{minFreeMiB: minFreeMiB}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return j.failf("[create-snapshot][ERR] 创建快照失败: %v", err)
	}
	_ = os.Chmod(backupDir, 0o700)
	if snapRoot == "" {
		snapRoot = "/"
	}
	j.realSnapRoot = mustAbs(snapRoot)
	j.realBdir = pyRealpath(backupDir)
	if openclashDir != "" {
		if _, ok := toSnapRel(openclashDir, j.realSnapRoot); !ok {
			return j.failf("[create-snapshot][ERR] openclash_dir 不在快照白名单根目录内: %s (root=%s)", openclashDir, j.realSnapRoot)
		}
	}
	rawCandidates := []string{filepath.Join(j.realSnapRoot, "etc", "config", "openclash")}
	for _, p := range []string{targetCfg, landingFile, highRiskFile, ruleSymlink, secretsFile} {
		if p != "" {
			rawCandidates = append(rawCandidates, p)
		}
	}
	targets, msg := dedupSnapshotTargets(rawCandidates, j.realSnapRoot)
	if msg != "" {
		return j.failf("%s", msg)
	}
	managedTargets, items, spaceSources, msg := selectSnapshotItems(targets, j.realSnapRoot)
	if msg != "" {
		return j.failf("%s", msg)
	}
	if len(items) == 0 {
		return j.failf("[create-snapshot][ERR] 未找到任何可归档的现存受管目标 (root=%s)", j.realSnapRoot)
	}
	if hostHasStatvfs() {
		msg, code := checkSpaceMessage(backupDir, minFreeMiB, spaceSources)
		j.stderr.WriteString(msg)
		if code != 0 {
			return Result{ErrText: j.stderr.String(), Code: 1}
		}
	}
	ancestors, msg := snapshotAncestors(items, j.realSnapRoot)
	if msg != "" {
		return j.failf("%s", msg)
	}
	sortedItems := append([]snapshotItem{}, items...)
	sort.SliceStable(sortedItems, func(a, b int) bool { return sortedItems[a].rel < sortedItems[b].rel })
	return j.buildAndPublish(ancestors, sortedItems, managedTargets, restoreRoot)
}

// dedupSnapshotTargets validates and de-duplicates the managed candidates; a
// non-empty message is the exact error line.
func dedupSnapshotTargets(rawCandidates []string, realSnapRoot string) ([]dedupTarget, string) {
	var out []dedupTarget
	seen := map[string]bool{}
	for _, cand := range rawCandidates {
		relP, ok := toSnapRel(cand, realSnapRoot)
		if !ok {
			return nil, fmt.Sprintf("[create-snapshot][ERR] 受管路径不在快照白名单根目录内: %s (root=%s)", cand, realSnapRoot)
		}
		if isExcludedRuntimePath(relP) {
			return nil, fmt.Sprintf("[create-snapshot][ERR] 拒绝包含运行时半成品/缓存作为受管目标: %s", relP)
		}
		if seen[relP] {
			continue
		}
		seen[relP] = true
		if err := assertNoEscapingParentSymlink(realSnapRoot, relP); err != nil {
			return nil, fmt.Sprintf("[create-snapshot][ERR] %v", err)
		}
		absCand, aerr := filepath.Abs(cand)
		if aerr != nil {
			absCand = cand
		}
		out = append(out, dedupTarget{rel: relP, abs: absCand})
	}
	return out, ""
}

// selectSnapshotItems classifies each target (symlink / regular file /
// absent) into the manifest managed_targets map and the archive item list.
func selectSnapshotItems(targets []dedupTarget, realSnapRoot string) (map[string]any, []snapshotItem, []string, string) {
	managed := map[string]any{}
	var items []snapshotItem
	var spaceSources []string
	for _, tgt := range targets {
		st, lerr := os.Lstat(tgt.abs)
		if lerr == nil && st.Mode()&os.ModeSymlink != 0 {
			linkVal, rerr := os.Readlink(tgt.abs)
			if rerr != nil {
				return nil, nil, nil, fmt.Sprintf("[create-snapshot][ERR] 创建快照失败: %v", rerr)
			}
			rootPrefix := strings.TrimRight(realSnapRoot, "/") + "/"
			if strings.HasPrefix(linkVal, rootPrefix) {
				linkVal = "/" + linkVal[len(rootPrefix):]
			}
			if _, ok, msg := symlinkTargetUnderPrefix(tgt.rel, linkVal); !ok {
				return nil, nil, nil, fmt.Sprintf("[create-snapshot][ERR] %s", msg)
			}
			managed[tgt.rel] = map[string]any{"state": "present", "type": "symlink", "linkname": linkVal}
			items = append(items, snapshotItem{rel: tgt.rel, abs: tgt.abs, kind: "symlink", link: linkVal})
			continue
		}
		if lerr == nil {
			if !st.Mode().IsRegular() {
				return nil, nil, nil, fmt.Sprintf("[create-snapshot][ERR] 受管目标类型不支持（仅允许常规文件或安全符号链接）: %s", tgt.abs)
			}
			digest, derr := SHA256File(tgt.abs)
			if derr != nil {
				return nil, nil, nil, fmt.Sprintf("[create-snapshot][ERR] 创建快照失败: %v", derr)
			}
			managed[tgt.rel] = map[string]any{"state": "present", "type": "file", "sha256": digest}
			items = append(items, snapshotItem{rel: tgt.rel, abs: tgt.abs, kind: "file", mode: st.Mode().Perm(), size: st.Size(), sha: digest})
			spaceSources = append(spaceSources, tgt.abs)
			continue
		}
		if !lexists(tgt.abs) {
			managed[tgt.rel] = map[string]any{"state": "absent"}
			continue
		}
		// Any other lstat error is unexpected; mirror Python's exception path.
		return nil, nil, nil, fmt.Sprintf("[create-snapshot][ERR] 创建快照失败: %v", lerr)
	}
	return managed, items, spaceSources, ""
}

// snapshotAncestors returns the sorted whitelisted ancestor directories of
// all items and requires each to be a real directory.
func snapshotAncestors(items []snapshotItem, realSnapRoot string) ([]string, string) {
	set := map[string]bool{}
	for _, item := range items {
		curRel := pyPosixDirname(item.rel)
		for curRel != "" && curRel != "." && curRel != "/" {
			if isUnderAllowedPrefix(curRel) {
				set[curRel] = true
			}
			nxt := pyPosixDirname(curRel)
			if nxt == curRel {
				break
			}
			curRel = nxt
		}
	}
	sorted := make([]string, 0, len(set))
	for rel := range set {
		sorted = append(sorted, rel)
	}
	sort.Strings(sorted)
	for _, ancRel := range sorted {
		ancAbs := filepath.Join(realSnapRoot, filepath.FromSlash(ancRel))
		st, lerr := os.Lstat(ancAbs)
		if lerr != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return nil, fmt.Sprintf("[create-snapshot][ERR] 受管目标祖先目录非法（非实体目录或为符号链接）: %s", ancAbs)
		}
	}
	return sorted, ""
}

// buildAndPublish writes the temp archive + sidecar, runs the space check and
// the --require-manifest restore dry-run, then renames both into place.
// Every failure removes the temp files before returning.
func (j *snapshotJob) buildAndPublish(ancestors []string, items []snapshotItem, managedTargets map[string]any, restoreRoot string) Result {
	ts := time.Now().UTC().Format("20060102-150405")
	uniq := fmt.Sprintf("%s-%d-%s", ts, os.Getpid(), randHex(4))
	p := snapshotPaths{finalBase: fmt.Sprintf("openclash-backup-%s.tar.gz", uniq)}
	p.finalArch = filepath.Join(j.realBdir, p.finalBase)
	p.finalSha = p.finalArch + ".sha256"
	p.tmpArch = filepath.Join(j.realBdir, fmt.Sprintf(".tmp-snap-%s.tar.gz", uniq))
	p.tmpSha = p.tmpArch + ".sha256"

	success := false
	defer func() {
		if !success {
			p.cleanupTemps()
		}
	}()
	fail := func(err error) Result {
		p.cleanupTemps()
		return j.failf("[create-snapshot][ERR] 创建快照失败: %v", err)
	}
	if err := writeSnapshotArchive(p.tmpArch, j.realSnapRoot, ancestors, items, managedTargets); err != nil {
		return fail(err)
	}
	if err := os.Chmod(p.tmpArch, 0o600); err != nil {
		return fail(err)
	}
	archSHA, err := SHA256File(p.tmpArch)
	if err != nil {
		return fail(err)
	}
	if err := AtomicWriteText(p.tmpSha, fmt.Sprintf("%s  %s\n", archSHA, p.finalBase), 0o600); err != nil {
		return fail(err)
	}
	if res, ok := j.selfCheck(p, restoreRoot); !ok {
		return res
	}
	for _, step := range []func() error{
		func() error { return os.Rename(p.tmpArch, p.finalArch) },
		func() error { return os.Chmod(p.finalArch, 0o600) },
		func() error { return os.Rename(p.tmpSha, p.finalSha) },
		func() error { return os.Chmod(p.finalSha, 0o600) },
	} {
		if err := step(); err != nil {
			return fail(err)
		}
	}
	success = true
	return Result{OutText: p.finalArch + "\n", ErrText: j.stderr.String()}
}

// selfCheck re-checks free space and dry-runs safe-restore on the temp
// archive; ok=false carries the failure Result (temps already removed).
func (j *snapshotJob) selfCheck(p snapshotPaths, restoreRoot string) (Result, bool) {
	if hostHasStatvfs() {
		msg, code := checkSpaceMessage(j.realBdir, j.minFreeMiB, nil)
		j.stderr.WriteString(msg)
		if code != 0 {
			p.cleanupTemps()
			return Result{ErrText: j.stderr.String(), Code: 1}, false
		}
	}
	_, restoreErr, restoreCode := safeRestoreOutcome(j.realBdir, p.tmpArch, restoreRoot, true, true)
	j.stderr.WriteString(restoreErr)
	if restoreCode != 0 {
		j.stderr.WriteString("[create-snapshot][ERR] 新建快照未通过受管清单可恢复性自检\n")
		p.cleanupTemps()
		return Result{ErrText: j.stderr.String(), Code: 1}, false
	}
	return Result{}, true
}

// snapshotTarWriter wraps the tar+gzip+file stack of the temp archive.
type snapshotTarWriter struct {
	f  *os.File
	gz *gzip.Writer
	tw *tar.Writer
}

func (w *snapshotTarWriter) closeAll() error {
	if err := w.tw.Close(); err != nil {
		return err
	}
	if err := w.gz.Close(); err != nil {
		return err
	}
	return w.f.Close()
}

func (w *snapshotTarWriter) failClose(err error) error {
	_ = w.tw.Close()
	_ = w.gz.Close()
	_ = w.f.Close()
	return err
}

// writeSnapshotArchive writes ancestors, items (sorted) and finally the
// manifest member, in that order.
func writeSnapshotArchive(tmpArch, realSnapRoot string, ancestors []string, items []snapshotItem, managedTargets map[string]any) error {
	f, err := os.OpenFile(tmpArch, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	w := &snapshotTarWriter{f: f, gz: gz, tw: tar.NewWriter(gz)}
	entries := make([]any, 0, len(ancestors)+len(items))
	for _, ancRel := range ancestors {
		ent, err := w.writeAncestor(realSnapRoot, ancRel)
		if err != nil {
			return w.failClose(err)
		}
		entries = append(entries, ent)
	}
	for _, item := range items {
		ent, err := w.writeItem(item)
		if err != nil {
			return w.failClose(err)
		}
		entries = append(entries, ent)
	}
	manifestObj := map[string]any{
		"schema_version":  1,
		"format":          "homenet-managed-snapshot-v1",
		"created_at_utc":  nowISOUTCMicro(),
		"entries":         entries,
		"managed_targets": managedTargets,
	}
	mBytes := []byte(pyJSONEncodeSorted(manifestObj) + "\n")
	mHdr := &tar.Header{Name: manifestMemberName, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(mBytes))}
	if werr := w.tw.WriteHeader(mHdr); werr != nil {
		return w.failClose(werr)
	}
	if _, werr := w.tw.Write(mBytes); werr != nil {
		return w.failClose(werr)
	}
	return w.closeAll()
}

func (w *snapshotTarWriter) writeAncestor(realSnapRoot, ancRel string) (any, error) {
	st, lerr := os.Lstat(filepath.Join(realSnapRoot, filepath.FromSlash(ancRel)))
	if lerr != nil {
		return nil, lerr
	}
	dirMode := st.Mode().Perm()
	if dirMode == 0 {
		dirMode = 0o755
	}
	hdr := &tar.Header{Name: ancRel, Typeflag: tar.TypeDir, Mode: int64(dirMode), Size: 0}
	if werr := w.tw.WriteHeader(hdr); werr != nil {
		return nil, werr
	}
	return map[string]any{"path": ancRel, "type": "dir", "mode": int(dirMode)}, nil
}

func (w *snapshotTarWriter) writeItem(item snapshotItem) (any, error) {
	if item.kind == "symlink" {
		hdr := &tar.Header{Name: item.rel, Typeflag: tar.TypeSymlink, Linkname: item.link, Mode: 0o777, Size: 0}
		if werr := w.tw.WriteHeader(hdr); werr != nil {
			return nil, werr
		}
		return map[string]any{"path": item.rel, "type": "symlink", "linkname": item.link}, nil
	}
	hdr := &tar.Header{Name: item.rel, Typeflag: tar.TypeReg, Mode: int64(item.mode), Size: item.size}
	if werr := w.tw.WriteHeader(hdr); werr != nil {
		return nil, werr
	}
	fp, oerr := os.Open(item.abs)
	if oerr != nil {
		return nil, oerr
	}
	_, cperr := io.Copy(w.tw, fp)
	fp.Close()
	if cperr != nil {
		return nil, cperr
	}
	return map[string]any{"path": item.rel, "type": "file", "mode": int(item.mode), "size": item.size, "sha256": item.sha}, nil
}

// toSnapRel mirrors _to_snap_rel.
func toSnapRel(absPath, snapRoot string) (string, bool) {
	realRoot := mustAbs(snapRoot)
	absP, err := filepath.Abs(absPath)
	if err != nil {
		return "", false
	}
	if !pyCommonpathContains(realRoot, absP) {
		return "", false
	}
	rel, rerr := pyRelSlash(realRoot, absP)
	if rerr != nil {
		return "", false
	}
	if !isUnderAllowedPrefix(rel) {
		return "", false
	}
	return pyNormpath(rel), true
}

func nowISOUTCMicro() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00")
}
