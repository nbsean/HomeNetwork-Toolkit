package policy

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// safe-restore: 1:1 port of cmd_safe_restore. The (since PR-G4 deleted)
// Python engine was the reference for stdout/stderr/exit code, now frozen in
// testdata/engine-golden.json; every message below is copied verbatim.

var sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type tarMember struct {
	name     string
	typeflag byte
	size     int64
	mode     int64
	linkname string
}

func (m tarMember) isDir() bool { return m.typeflag == tar.TypeDir }

func (m tarMember) isFile() bool {
	return m.typeflag == tar.TypeReg || m.typeflag == tar.TypeRegA || m.typeflag == tar.TypeCont
}

func (m tarMember) isSym() bool  { return m.typeflag == tar.TypeSymlink }
func (m tarMember) isLink() bool { return m.typeflag == tar.TypeLink }
func (m tarMember) isSpecial() bool {
	switch m.typeflag {
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		return true
	}
	return false
}

type tarArchive struct {
	f  *os.File
	gz *gzip.Reader
	tr *tar.Reader
}

func openTarArchive(path string) (*tarArchive, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	head := make([]byte, 6)
	n, _ := io.ReadFull(f, head)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	a := &tarArchive{f: f}
	var stream io.Reader = f
	switch {
	case n >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		gz, gerr := gzip.NewReader(f)
		if gerr != nil {
			f.Close()
			return nil, gerr
		}
		a.gz = gz
		stream = gz
	case n >= 3 && string(head[:3]) == "BZh":
		stream = bzip2.NewReader(f)
	case n >= 6 && bytes.Equal(head[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		f.Close()
		return nil, fmt.Errorf("xz 压缩归档不受支持")
	}
	// PR-G4 (ruling C4-a.2): every pass over the archive counts the real
	// decompressed bytes against MaxRestoreDecompressedBytes (fail-closed).
	a.tr = tar.NewReader(&limitCounter{r: stream, max: MaxRestoreDecompressedBytes})
	return a, nil
}

func (a *tarArchive) Close() {
	if a.gz != nil {
		_ = a.gz.Close()
	}
	_ = a.f.Close()
}

func readArchiveMembers(arch *tarArchive) ([]tarMember, error) {
	var members []tarMember
	for {
		hdr, err := arch.tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return members, bombError(err)
		}
		if len(members) >= MaxRestoreMembers {
			return members, errBombMembers
		}
		members = append(members, tarMember{
			name:     hdr.Name,
			typeflag: hdr.Typeflag,
			size:     hdr.Size,
			mode:     hdr.Mode,
			linkname: hdr.Linkname,
		})
	}
	return members, nil
}

func readManifestMemberBytes(path string) ([]byte, error) {
	arch, err := openTarArchive(path)
	if err != nil {
		return nil, err
	}
	defer arch.Close()
	for {
		hdr, rerr := arch.tr.Next()
		if rerr == io.EOF {
			return nil, fmt.Errorf("manifest member vanished")
		}
		if rerr != nil {
			return nil, rerr
		}
		if hdr.Name != manifestMemberName {
			continue
		}
		return io.ReadAll(io.LimitReader(arch.tr, legacyRestoreMaxBytes+1))
	}
}

type manifestEntry struct {
	ep  string
	obj orderedJSONObject
}

type manifestTarget struct {
	rel      string
	state    string
	hasState bool
	spec     orderedJSONObject
}

type managedSnapshot struct {
	rawEntries []json.RawMessage
	entries    []manifestEntry
	targets    []manifestTarget
}

func parseManagedSnapshot(raw []byte) (*managedSnapshot, string) {
	var probe any
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, "[safe-restore][ERR] 无法解析受管清单 JSON: " + err.Error()
	}
	root, ok := probe.(map[string]any)
	if !ok {
		return nil, "[safe-restore][ERR] 受管清单格式非法或版本不受支持"
	}
	_ = root
	obj, err := parseOrderedJSONObject(raw)
	if err != nil {
		return nil, "[safe-restore][ERR] 无法解析受管清单 JSON: " + err.Error()
	}
	schemaRaw, hasSchema := obj.raw("schema_version")
	if !hasSchema || !pyJSONScalarEqualsOne(schemaRaw) {
		return nil, "[safe-restore][ERR] 受管清单格式非法或版本不受支持"
	}
	formatRaw, hasFormat := obj.raw("format")
	formatStr, formatOK := rawJSONString(formatRaw)
	if !hasFormat || !formatOK || formatStr != "homenet-managed-snapshot-v1" {
		return nil, "[safe-restore][ERR] 受管清单格式非法或版本不受支持"
	}
	entriesRaw, hasEntries := obj.raw("entries")
	if !hasEntries || !rawJSONIsArray(entriesRaw) {
		return nil, "[safe-restore][ERR] 受管清单格式非法或版本不受支持"
	}
	targetsRaw, hasTargets := obj.raw("managed_targets")
	if !hasTargets || !rawJSONIsObject(targetsRaw) {
		return nil, "[safe-restore][ERR] 受管清单格式非法或版本不受支持"
	}
	rawEntries, aerr := parseOrderedJSONArray(entriesRaw)
	if aerr != nil {
		return nil, "[safe-restore][ERR] 无法解析受管清单 JSON: " + aerr.Error()
	}
	targetsObj, terr := parseOrderedJSONObject(targetsRaw)
	if terr != nil {
		return nil, "[safe-restore][ERR] 无法解析受管清单 JSON: " + terr.Error()
	}
	snap := &managedSnapshot{rawEntries: rawEntries}
	for _, rel := range targetsObj.keys {
		specRaw := targetsObj.vals[rel]
		tgt := manifestTarget{rel: rel}
		if rawJSONIsObject(specRaw) {
			spec, oerr := parseOrderedJSONObject(specRaw)
			if oerr == nil {
				tgt.spec = spec
				if stateRaw, ok := spec.raw("state"); ok {
					if stateStr, sok := rawJSONString(stateRaw); sok && (stateStr == "present" || stateStr == "absent") {
						tgt.state = stateStr
						tgt.hasState = true
					}
				}
			}
		}
		snap.targets = append(snap.targets, tgt)
	}
	return snap, ""
}

// safeRestoreCtx accumulates the exact stderr text of one safe-restore run.
type safeRestoreCtx struct {
	stderr strings.Builder
}

func (c *safeRestoreCtx) errf(format string, args ...any) {
	c.stderr.WriteString(fmt.Sprintf(format, args...) + "\n")
}

func (c *safeRestoreCtx) fail() (string, string, int) {
	return "", c.stderr.String(), 1
}

// cmdSafeRestore is the surface-facing wrapper; create-snapshot consumes
// safeRestoreOutcome directly so internal/policy never touches process streams.
func cmdSafeRestore(backupDir, archivePath, restoreRoot string, dryRun, requireManifest bool) Result {
	stdout, stderr, code := safeRestoreOutcome(backupDir, archivePath, restoreRoot, dryRun, requireManifest)
	return Result{OutText: stdout, ErrText: stderr, Code: code}
}

// safeRestoreOutcome runs the checks in the reference order: archive
// location + SHA256 sidecar, member listing, manifest load, payload member
// validation, manifest/archive consistency, managed targets, disk space,
// network-reload prediction, then dry-run report or the real restore.
// Every helper returns the exact first error line ("" = pass).
func safeRestoreOutcome(backupDir, archivePath, restoreRoot string, dryRun, requireManifest bool) (string, string, int) {
	c := &safeRestoreCtx{}
	realBdir := pyRealpath(backupDir)
	realArch := pyRealpath(archivePath)
	if msg := verifyArchiveDigest(realBdir, realArch, archivePath); msg != "" {
		c.errf("%s", msg)
		return c.fail()
	}
	payload, manifest, msg := loadArchiveAndManifest(realArch)
	if msg != "" {
		c.errf("%s", msg)
		return c.fail()
	}
	if manifest == nil {
		if requireManifest {
			c.errf("[safe-restore][ERR] LEGACY_SNAPSHOT_NO_MANIFEST: 旧格式快照缺少受管文件清单，无法证明完整回滚，拒绝恢复（未删除任何文件）")
			return c.fail()
		}
		c.errf("[safe-restore][WARN] LEGACY_SNAPSHOT_PARTIAL_RESTORE: 旧格式快照缺少受管文件清单，仅执行白名单安全覆盖恢复，不删除任何现有文件")
	}
	pv, msg := validatePayloadMembers(payload)
	if msg == "" && manifest != nil {
		msg = matchManifestToArchive(manifest, pv.order, pv.archiveInfo)
		if msg == "" {
			msg = validateManagedTargets(manifest)
		}
	}
	if msg == "" {
		msg = checkRestoreSpace(realBdir, restoreRoot, pv.payloadBytes)
	}
	if msg != "" {
		c.errf("%s", msg)
		return c.fail()
	}
	needsNetworkReload := predictNetworkReload(payload, manifest)
	if dryRun {
		tag := "LEGACY_NO_MANIFEST"
		if manifest != nil {
			tag = "MANIFEST_VERIFIED"
		}
		c.errf("[dry-run] SHA256 与安全审查通过（%s，共 %d 个白名单条目），目标恢复根: %s", tag, len(payload), restoreRoot)
		return "", c.stderr.String(), 0
	}
	code := c.realRestore(realBdir, realArch, restoreRoot, manifest, payload, pv.order, pv.archiveInfo, needsNetworkReload)
	if code != 0 {
		return "", c.stderr.String(), 1
	}
	c.errf("[safe-restore] 已通过 SHA256 与隔离预解压安全恢复快照至 %s", restoreRoot)
	return fmt.Sprintf("NETWORK_RELOAD=%d\n", boolInt(needsNetworkReload)), c.stderr.String(), 0
}

// verifyArchiveDigest checks the archive location and its .sha256 sidecar.
func verifyArchiveDigest(realBdir, realArch, archivePath string) string {
	if !fileIsFile(realArch) {
		return fmt.Sprintf("[safe-restore][ERR] 快照文件不存在: %s", archivePath)
	}
	if !pyCommonpathContains(realBdir, realArch) {
		return fmt.Sprintf("[safe-restore][ERR] 拒绝恢复备份目录之外的归档: %s", archivePath)
	}
	shaFile := realArch + ".sha256"
	if !fileIsFile(shaFile) {
		return fmt.Sprintf("[safe-restore][ERR] 缺少 SHA256 校验文件，拒绝恢复: %s", shaFile)
	}
	shaRaw, err := os.ReadFile(shaFile)
	if err != nil {
		return fmt.Sprintf("[safe-restore][ERR] 无法读取 SHA256 校验文件: %v", err)
	}
	shaParts := strings.Fields(strings.ToValidUTF8(string(shaRaw), "\uFFFD"))
	if len(shaParts) == 0 {
		return "[safe-restore][ERR] SHA256 校验文件为空"
	}
	expectedSHA := strings.ToLower(shaParts[0])
	if !sha256HexPattern.MatchString(expectedSHA) {
		return "[safe-restore][ERR] SHA256 校验文件格式非法"
	}
	actualSHA, err := SHA256File(realArch)
	if err != nil {
		return fmt.Sprintf("[safe-restore][ERR] 无法计算快照 SHA256: %v", err)
	}
	if actualSHA != expectedSHA {
		return "[safe-restore][ERR] 快照 SHA256 校验失败，文件可能已损坏或被篡改！"
	}
	return ""
}

// loadArchiveAndManifest lists members, splits off the manifest member and
// parses it (nil manifest = legacy snapshot).
func loadArchiveAndManifest(realArch string) ([]tarMember, *managedSnapshot, string) {
	arch, err := openTarArchive(realArch)
	if err != nil {
		return nil, nil, fmt.Sprintf("[safe-restore][ERR] 无法打开归档: %v", err)
	}
	members, err := readArchiveMembers(arch)
	arch.Close()
	if err != nil {
		return nil, nil, fmt.Sprintf("[safe-restore][ERR] 读取归档成员失败（文件可能截断或损坏）: %v", err)
	}
	if len(members) == 0 {
		return nil, nil, "[safe-restore][ERR] 快照归档为空"
	}
	manifestCount := 0
	var mm tarMember
	payload := make([]tarMember, 0, len(members))
	for _, m := range members {
		if m.name == manifestMemberName {
			manifestCount++
			mm = m
		} else {
			payload = append(payload, m)
		}
	}
	if manifestCount > 1 {
		return nil, nil, "[safe-restore][ERR] 归档包含重复的受管清单成员"
	}
	if len(payload) == 0 {
		return nil, nil, "[safe-restore][ERR] 快照归档不包含任何受管载荷条目"
	}
	if manifestCount == 0 {
		return payload, nil, ""
	}
	manifest, msg := loadManifestMember(realArch, mm)
	return payload, manifest, msg
}

func loadManifestMember(realArch string, mm tarMember) (*managedSnapshot, string) {
	if !mm.isFile() || mm.size <= 0 || mm.size > legacyRestoreMaxBytes {
		return nil, "[safe-restore][ERR] 归档内受管清单成员类型或大小非法"
	}
	rawManifest, rerr := readManifestMemberBytes(realArch)
	if rerr != nil {
		return nil, fmt.Sprintf("[safe-restore][ERR] 无法解析受管清单 JSON: %v", rerr)
	}
	if len(rawManifest) > legacyRestoreMaxBytes {
		return nil, "[safe-restore][ERR] 无法解析受管清单 JSON: manifest too large"
	}
	return parseManagedSnapshot(rawManifest)
}

// payloadView is the validated payload in archive order.
type payloadView struct {
	payloadBytes int64
	archiveInfo  map[string]tarMember
	order        []string
}

// validatePayloadMembers validates each payload member in archive order.
func validatePayloadMembers(payload []tarMember) (payloadView, string) {
	pv := payloadView{archiveInfo: map[string]tarMember{}, order: make([]string, 0, len(payload))}
	seenPaths := map[string]bool{}
	for _, m := range payload {
		rawName := m.name
		if strings.HasPrefix(rawName, "/") || strings.Contains(rawName, "\\") {
			return pv, fmt.Sprintf("[safe-restore][ERR] 拒绝绝对路径或非法分隔符条目: %s", rawName)
		}
		if hasDotDotComponent(rawName) {
			return pv, fmt.Sprintf("[safe-restore][ERR] 拒绝路径穿越条目: %s", rawName)
		}
		if !isUnderAllowedPrefix(rawName) {
			return pv, fmt.Sprintf("[safe-restore][ERR] 拒绝白名单之外的恢复路径: %s", rawName)
		}
		normName := pyNormpath(rawName)
		if isExcludedRuntimePath(normName) {
			return pv, fmt.Sprintf("[safe-restore][ERR] 拒绝包含运行时半成品/缓存的归档条目: %s", rawName)
		}
		if seenPaths[normName] {
			return pv, fmt.Sprintf("[safe-restore][ERR] 拒绝重复路径条目: %s", normName)
		}
		seenPaths[normName] = true
		pv.archiveInfo[normName] = m
		pv.order = append(pv.order, normName)
		if msg := validateMemberKind(m); msg != "" {
			return pv, msg
		}
		if !m.isSym() && !m.isLink() && m.isFile() && m.size > 0 {
			pv.payloadBytes += m.size
		}
	}
	return pv, ""
}

// validateMemberKind rejects special files and out-of-bounds links.
func validateMemberKind(m tarMember) string {
	if m.isSpecial() {
		return fmt.Sprintf("[safe-restore][ERR] 拒绝设备/FIFO 特殊文件: %s", m.name)
	}
	if m.isLink() {
		ln := m.linkname
		if strings.HasPrefix(ln, "/") || hasDotDotComponent(ln) || !isUnderAllowedPrefix(ln) {
			return fmt.Sprintf("[safe-restore][ERR] 拒绝越界硬链接: %s -> %s", m.name, ln)
		}
		return ""
	}
	if m.isSym() {
		if _, ok, msg := symlinkTargetUnderPrefix(m.name, m.linkname); !ok {
			return fmt.Sprintf("[safe-restore][ERR] %s", msg)
		}
	}
	return ""
}

// matchManifestToArchive decodes the manifest entries and requires set
// equality plus per-member type agreement with the archive.
func matchManifestToArchive(manifest *managedSnapshot, order []string, archiveInfo map[string]tarMember) string {
	entries, msg := decodeManifestEntries(manifest, order)
	if msg != "" {
		return msg
	}
	manifest.entries = entries
	byPath := map[string]manifestEntry{}
	for _, ent := range entries {
		byPath[ent.ep] = ent
	}
	if len(byPath) != len(archiveInfo) {
		return "[safe-restore][ERR] 归档成员集合与受管清单不一致，拒绝恢复！"
	}
	for ep := range archiveInfo {
		if _, ok := byPath[ep]; !ok {
			return "[safe-restore][ERR] 归档成员集合与受管清单不一致，拒绝恢复！"
		}
	}
	for _, ent := range entries {
		tm := archiveInfo[ent.ep]
		typeRaw, _ := ent.obj.raw("type")
		etype := pyStrOfRaw(typeRaw)
		switch etype {
		case "dir":
			if !tm.isDir() {
				return fmt.Sprintf("[safe-restore][ERR] 清单目录类型不匹配: %s", ent.ep)
			}
		case "file":
			if !tm.isFile() {
				return fmt.Sprintf("[safe-restore][ERR] 清单文件类型不匹配: %s", ent.ep)
			}
		case "symlink":
			linkRaw, hasLink := ent.obj.raw("linkname")
			wantLink, wantOK := rawJSONString(linkRaw)
			if !tm.isSym() || !hasLink || !wantOK || tm.linkname != wantLink {
				return fmt.Sprintf("[safe-restore][ERR] 清单符号链接与归档不匹配: %s", ent.ep)
			}
		default:
			return fmt.Sprintf("[safe-restore][ERR] 清单包含未知条目类型: %s (%s)", ent.ep, etype)
		}
	}
	return ""
}

// checkRestoreSpace is the pre-restore free-space check for the backup
// staging area and the restore target (skipped where statvfs is missing).
func checkRestoreSpace(realBdir, restoreRoot string, payloadBytes int64) string {
	minRestoreMiB := int64(1)
	if v := os.Getenv("RESTORE_MIN_FREE_MIB"); v != "" {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			if n < 0 {
				n = 0
			}
			minRestoreMiB = n
		}
	}
	neededRestore := payloadBytes*2 + minRestoreMiB*1024*1024
	neededStaging := payloadBytes + minRestoreMiB*1024*1024
	for _, chk := range []struct {
		dir   string
		need  int64
		label string
	}{
		{realBdir, neededStaging, "备份暂存分区"},
		{existingAncestor(restoreRoot), neededRestore, "恢复目标分区"},
	} {
		avail, ok := availableBytes(chk.dir)
		if !ok {
			continue // Python's `if hasattr(os, "statvfs")` is false on Windows.
		}
		if avail < chk.need {
			return fmt.Sprintf("[safe-restore][ERR] %s磁盘空间不足: 需要 %d 字节，可用 %d 字节（目录: %s）", chk.label, chk.need, avail, chk.dir)
		}
	}
	return ""
}

// predictNetworkReload: a restored or undone network/wireless config file
// requires a network reload.
func predictNetworkReload(payload []tarMember, manifest *managedSnapshot) bool {
	for _, m := range payload {
		if !m.isDir() && networkReloadTriggerPath[pyNormpath(m.name)] {
			return true
		}
	}
	if manifest == nil {
		return false
	}
	for _, tgt := range manifest.targets {
		if tgt.stateAbsent() && networkReloadTriggerPath[pyNormpath(tgt.rel)] {
			return true
		}
	}
	return false
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func hasDotDotComponent(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

// objRawForManifest is intentionally absent: the manifest is decoded once into
// ordered structures so validation order matches Python's dict iteration.

func decodeManifestEntries(manifest *managedSnapshot, archiveOrder []string) ([]manifestEntry, string) {
	_ = archiveOrder
	var entries []manifestEntry
	seen := map[string]bool{}
	for _, raw := range manifest.rawEntries {
		obj, err := parseOrderedJSONObject(raw)
		if err != nil || !rawJSONIsObject(raw) {
			return nil, "[safe-restore][ERR] 受管清单条目结构非法"
		}
		pathRaw, hasPath := obj.raw("path")
		pathStr, pathOK := rawJSONString(pathRaw)
		if !hasPath || !pathOK {
			return nil, "[safe-restore][ERR] 受管清单条目结构非法"
		}
		ep := pyNormpath(pathStr)
		if seen[ep] || !isUnderAllowedPrefix(ep) {
			return nil, fmt.Sprintf("[safe-restore][ERR] 受管清单条目路径重复或越界: %s", ep)
		}
		seen[ep] = true
		entries = append(entries, manifestEntry{ep: ep, obj: obj})
	}
	return entries, ""
}

func validateManagedTargets(manifest *managedSnapshot) string {
	for _, tgt := range manifest.targets {
		if strings.Contains(tgt.rel, "\\") || hasDotDotComponent(tgt.rel) || !isUnderAllowedPrefix(tgt.rel) {
			return fmt.Sprintf("[safe-restore][ERR] 受管目标路径越界: %s", tgt.rel)
		}
		if !tgt.hasState {
			return fmt.Sprintf("[safe-restore][ERR] 受管目标状态非法: %s", tgt.rel)
		}
	}
	return ""
}

func (t manifestTarget) stateAbsent() bool { return t.state == "absent" }
