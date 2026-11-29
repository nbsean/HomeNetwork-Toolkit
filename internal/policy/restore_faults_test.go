package policy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// PR-G4 negative tests for the safe-restore failure paths (blueprint part 2
// C4-b). Fault seams (internal/policy/faults.go) are replaced through the
// seam* helpers, which restore them with t.Cleanup; nothing runs in parallel.

// restoreBox is the layout of test_p03_safe_restore_failure_removes_newly_
// created_nested_dirs_and_reports_nonempty: a v1 full snapshot holding two
// directories (new_nested/deep, new_empty/leaf) that do not exist live.
type restoreBox struct {
	bdir, rroot, arch          string
	liveUCI, liveCfg, liveLand string
	keepExisting               string
	newNested, newEmpty        string
}

func newRestoreBox(t *testing.T) *restoreBox {
	t.Helper()
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	b := &restoreBox{bdir: filepath.Join(tmp, "backups"), rroot: filepath.Join(tmp, "root")}
	oc := filepath.Join(b.rroot, "etc", "openclash")
	b.liveUCI = filepath.Join(b.rroot, "etc", "config", "openclash")
	b.liveCfg = filepath.Join(oc, "config", "OpenClash-v3.1.2-Final.yaml")
	b.liveLand = filepath.Join(oc, "sec_providers", "landing_nodes.yaml")
	b.keepExisting = filepath.Join(b.rroot, "etc", "config", "keep_existing")
	b.newNested = filepath.Join(oc, "new_nested")
	b.newEmpty = filepath.Join(oc, "new_empty")
	for _, d := range []string{b.bdir, filepath.Join(src, "etc", "openclash", "new_empty", "leaf")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	snap := map[string]string{
		"etc/config/openclash":                             "GEN1_OLD_UCI\n",
		"etc/openclash/config/OpenClash-v3.1.2-Final.yaml": "GEN1_OLD_CFG\n",
		"etc/openclash/new_nested/deep/item.yaml":          "GEN1_NESTED\n",
		"etc/openclash/sec_providers/landing_nodes.yaml":   "GEN1_OLD_LAND\n",
	}
	targets := map[string]any{
		"etc/openclash/sec_providers/high_risk_custom.yaml": map[string]any{"state": "absent"},
		"etc/openclash/rule_provider/high_risk_custom.yaml": map[string]any{"state": "absent"},
		"etc/openclash/sec_providers/secrets.yaml":          map[string]any{"state": "absent"},
	}
	for rel, body := range snap {
		p := filepath.Join(src, filepath.FromSlash(rel))
		tbWrite(t, p, body, 0o600)
		if !strings.Contains(rel, "new_nested") {
			sum, err := SHA256File(p)
			if err != nil {
				t.Fatal(err)
			}
			targets[rel] = map[string]any{"state": "present", "type": "file", "sha256": sum}
		}
	}
	b.arch = tbLegacySnapshot(t, b.bdir, src, targets, "openclash-backup-20260101-000001-999-legacy01.tar.gz")
	tbWrite(t, b.liveUCI, "GEN2_NEW_UCI\n", 0o600)
	tbWrite(t, b.liveCfg, "GEN2_NEW_CFG\n", 0o600)
	tbWrite(t, b.liveLand, "GEN2_NEW_LAND\n", 0o600)
	tbWrite(t, b.keepExisting, "KEEP_PREEXISTING\n", 0o644)
	return b
}

func (b *restoreBox) restore() (string, int) {
	_, stderr, code := safeRestoreOutcome(b.bdir, b.arch, b.rroot, false, true)
	return stderr, code
}

// treeState maps every path under root to its type, mode and content.
func treeState(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		st, lerr := os.Lstat(p)
		if lerr != nil {
			return lerr
		}
		rel, _ := filepath.Rel(root, p)
		v := st.Mode().String()
		if st.Mode().IsRegular() {
			raw, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			v += "|" + string(raw)
		}
		out[filepath.ToSlash(rel)] = v
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}

func diffTree(before, after map[string]string) []string {
	var d []string
	for k, v := range before {
		if av, ok := after[k]; !ok {
			d = append(d, "-"+k)
		} else if av != v {
			d = append(d, "~"+k)
		}
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			d = append(d, "+"+k)
		}
	}
	sort.Strings(d)
	return d
}

// txnLeftovers lists every .restore.* / .prerestore.* entry under root.
func txnLeftovers(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	for rel := range treeState(t, root) {
		base := filepath.Base(rel)
		if strings.Contains(base, ".restore.") || strings.Contains(base, ".prerestore.") {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out
}

func assertLineOrder(t *testing.T, stderr string, first, second string) {
	t.Helper()
	i, j := strings.Index(stderr, first), strings.Index(stderr, second)
	if i < 0 || j < 0 || i > j {
		t.Fatalf("stderr must contain %q before %q:\n%s", first, second, stderr)
	}
}

func failLandingStageChmod(t *testing.T, hook func()) {
	t.Helper()
	seamChmod(t, func(p string, _ os.FileMode) error {
		if strings.HasPrefix(filepath.Base(p), "landing_nodes.yaml.restore.") {
			if hook != nil {
				hook()
			}
			return errors.New("simulated Phase A staging chmod failure")
		}
		return nil
	})
}

// F-1 (safe_restore_exec.go realRestore / safe_restore_txn.go abortStage,
// ref secrets-engine.py:2538-2582) + #24 segment A: a Phase A failure (the
// .restore.* chmod of the last staged file) used to return 1 without the
// transaction cleanup, leaving .restore.* temps and .prerestore.* copies of
// live config in the live tree. Now: rc 1, the tree is byte-for-byte what it
// was before (no temps, no backups, created dirs removed, pre-existing files
// and dirs kept), and the original error is reported.
func TestSafeRestore_F1_PhaseAFailureCleansTempsBackupsAndCreatedDirs(t *testing.T) {
	b := newRestoreBox(t)
	before := treeState(t, b.rroot)
	failLandingStageChmod(t, nil)
	stderr, code := b.restore()
	if code != 1 {
		t.Fatalf("Phase A failure must return 1, got %d: %s", code, stderr)
	}
	if lo := txnLeftovers(t, b.rroot); len(lo) != 0 {
		t.Fatalf(".restore.*/.prerestore.* left behind: %v", lo)
	}
	if d := diffTree(before, treeState(t, b.rroot)); len(d) != 0 {
		t.Fatalf("live tree changed after Phase A failure: %v", d)
	}
	if !strings.Contains(stderr, "[safe-restore][ERR] 恢复写入异常: simulated Phase A staging chmod failure") {
		t.Fatalf("original Phase A error missing: %q", stderr)
	}
	if strings.Contains(stderr, "CREATED_DIR_RETAINED") {
		t.Fatalf("empty created dirs must be removed silently: %q", stderr)
	}
}

// F-1: a directory this run created that gained foreign content before the
// failure is retained with CREATED_DIR_RETAINED; the warning precedes the
// final "恢复写入异常" line (reference: `finally` before the outer `except`),
// and the cleanup warning never replaces the original error.
func TestSafeRestore_F1_PhaseAFailureRetainsNonEmptyCreatedDirWarnBeforeErr(t *testing.T) {
	b := newRestoreBox(t)
	stray := filepath.Join(b.newEmpty, "leaf", "stray.txt")
	failLandingStageChmod(t, func() { tbWrite(t, stray, "UNEXPECTED_STRAY\n", 0o600) })
	stderr, code := b.restore()
	if code != 1 {
		t.Fatalf("Phase A failure must return 1, got %d: %s", code, stderr)
	}
	if lo := txnLeftovers(t, b.rroot); len(lo) != 0 {
		t.Fatalf(".restore.*/.prerestore.* left behind: %v", lo)
	}
	if raw, err := os.ReadFile(stray); err != nil || string(raw) != "UNEXPECTED_STRAY\n" {
		t.Fatalf("foreign file in created dir must be kept: %q %v", raw, err)
	}
	if _, err := os.Lstat(b.newNested); !os.IsNotExist(err) {
		t.Fatalf("clean created dir new_nested must be removed: %v", err)
	}
	for p, want := range map[string]string{b.liveUCI: "GEN2_NEW_UCI\n", b.liveCfg: "GEN2_NEW_CFG\n", b.liveLand: "GEN2_NEW_LAND\n", b.keepExisting: "KEEP_PREEXISTING\n"} {
		if raw, err := os.ReadFile(p); err != nil || string(raw) != want {
			t.Fatalf("live %s = %q, %v", p, raw, err)
		}
	}
	assertLineOrder(t, stderr, "[safe-restore][WARN] CREATED_DIR_RETAINED", "[safe-restore][ERR] 恢复写入异常: simulated Phase A staging chmod failure")
	lines := strings.Split(strings.TrimRight(stderr, "\n"), "\n")
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "[safe-restore][ERR] 恢复写入异常: simulated Phase A staging chmod failure") {
		t.Fatalf("original error must be the last line, got %q", last)
	}
}

// F-1: the in-Phase-A TYPE_CONFLICT (a directory appears at a staged file's
// destination after the read-only precheck) is reported first, then the
// cleanup runs: no temps or backups remain, the foreign directory and the
// created dirs that now contain it are kept with CREATED_DIR_RETAINED.
func TestSafeRestore_F1_TypeConflictErrBeforeWarnKeepsForeignDir(t *testing.T) {
	b := newRestoreBox(t)
	foreign := filepath.Join(b.newNested, "deep", "item.yaml")
	seamChmod(t, func(p string, _ os.FileMode) error {
		if strings.HasPrefix(filepath.Base(p), "OpenClash-v3.1.2-Final.yaml.restore.") {
			if err := os.Mkdir(foreign, 0o755); err != nil {
				t.Errorf("mkdir foreign dir: %v", err)
			}
		}
		return nil
	})
	stderr, code := b.restore()
	if code != 1 {
		t.Fatalf("TYPE_CONFLICT must return 1, got %d: %s", code, stderr)
	}
	if lo := txnLeftovers(t, b.rroot); len(lo) != 0 {
		t.Fatalf(".restore.*/.prerestore.* left behind: %v", lo)
	}
	if st, err := os.Lstat(foreign); err != nil || !st.IsDir() {
		t.Fatalf("foreign directory must be kept: %v", err)
	}
	if _, err := os.Lstat(b.newEmpty); !os.IsNotExist(err) {
		t.Fatalf("clean created dir new_empty must be removed: %v", err)
	}
	for p, want := range map[string]string{b.liveUCI: "GEN2_NEW_UCI\n", b.liveCfg: "GEN2_NEW_CFG\n", b.liveLand: "GEN2_NEW_LAND\n", b.keepExisting: "KEEP_PREEXISTING\n"} {
		if raw, err := os.ReadFile(p); err != nil || string(raw) != want {
			t.Fatalf("live %s = %q, %v", p, raw, err)
		}
	}
	assertLineOrder(t, stderr, "[safe-restore][ERR] TYPE_CONFLICT: 无法用归档条目覆盖现有目录: "+foreign, "[safe-restore][WARN] CREATED_DIR_RETAINED")
	if strings.Contains(stderr, "恢复写入异常") {
		t.Fatalf("TYPE_CONFLICT path must not add a generic write error: %q", stderr)
	}
}

func seamOpen(t *testing.T, f func(name string) error) {
	t.Helper()
	real := fsOpen
	fsOpen = func(name string) (*os.File, error) {
		if err := f(name); err != nil {
			return nil, err
		}
		return real(name)
	}
	t.Cleanup(func() { fsOpen = real })
}

// zeroModeSecondOpenFails sets the live UCI file to 0000 and makes its first
// open fail with a permission error and its second open (after the temporary
// owner-read chmod) fail with errF2Open. It returns the open counter and the
// resolved live path safe-restore operates on (realRoot is a realpath).
func zeroModeSecondOpenFails(t *testing.T, b *restoreBox) (*int, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 0000 mode semantics verified on Linux CI")
	}
	if err := os.Chmod(b.liveUCI, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(b.liveUCI, 0o600) })
	target, err := filepath.EvalSymlinks(b.liveUCI)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	seamOpen(t, func(name string) error {
		if name != target {
			return nil
		}
		n++
		switch n {
		case 1:
			return &os.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
		case 2:
			return errors.New(errF2Open)
		}
		return nil
	})
	return &n, target
}

const errF2Open = "simulated 2nd open failure after temp chmod"

func liveMode(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

// F-2 (safe_restore_txn.go captureFileUndo, ref secrets-engine.py:2355-2382)
// + #25(a) (test_transaction_atomicity.py:1471-1489): the live file is 0000,
// the first open is denied, the temporary 0400 chmod succeeds and the second
// open fails. The Go port used to return without restoring the mode, leaving
// the live file at 0400. Now: rc 1, exactly 2 opens, mode back to 0000, the
// original open error reported, zero .restore.*/.prerestore.*, tree unchanged.
func TestSafeRestore_F2_ZeroModeSecondOpenFailRestoresMode(t *testing.T) {
	b := newRestoreBox(t)
	before := treeState(t, b.rroot)
	opens, _ := zeroModeSecondOpenFails(t, b)
	stderr, code := b.restore()
	if code != 1 {
		t.Fatalf("second open failure must return 1, got %d: %s", code, stderr)
	}
	if *opens != 2 {
		t.Fatalf("live file must be opened exactly 2 times, got %d", *opens)
	}
	if m := liveMode(t, b.liveUCI); m != 0 {
		t.Fatalf("temporary owner-read chmod not undone: mode %v, want 0000", m)
	}
	if !strings.Contains(stderr, "[safe-restore][ERR] 恢复写入异常: "+errF2Open) {
		t.Fatalf("original open error missing: %q", stderr)
	}
	if strings.Contains(stderr, "恢复临时提权后的文件原权限失败") {
		t.Fatalf("mode restore succeeded, no restore error expected: %q", stderr)
	}
	if err := os.Chmod(b.liveUCI, 0o600); err != nil {
		t.Fatal(err)
	}
	if lo := txnLeftovers(t, b.rroot); len(lo) != 0 {
		t.Fatalf(".restore.*/.prerestore.* left behind: %v", lo)
	}
	if d := diffTree(before, treeState(t, b.rroot)); len(d) != 0 {
		t.Fatalf("live tree changed after second open failure: %v", d)
	}
}

// F-2, second branch: the mode restore chmod also fails. The error carries
// both the original open error and the restore failure, original first (the
// reference raises only the restore error; Go never lets it mask the
// primary fault). rc 1, zero .restore.*/.prerestore.*, live content intact.
func TestSafeRestore_F2_ZeroModeSecondOpenAndModeRestoreFailReportsBoth(t *testing.T) {
	b := newRestoreBox(t)
	opens, target := zeroModeSecondOpenFails(t, b)
	seamChmod(t, func(p string, m os.FileMode) error {
		if p == target && m == 0 {
			return errors.New("simulated restore-0000 chmod fail")
		}
		return nil
	})
	stderr, code := b.restore()
	if code != 1 {
		t.Fatalf("second open + mode restore failure must return 1, got %d: %s", code, stderr)
	}
	if *opens != 2 {
		t.Fatalf("live file must be opened exactly 2 times, got %d", *opens)
	}
	restoreMsg := "恢复临时提权后的文件原权限失败 (" + target + " -> 0o0): simulated restore-0000 chmod fail"
	if !strings.Contains(stderr, "[safe-restore][ERR] 恢复写入异常: "+errF2Open+"; "+restoreMsg) {
		t.Fatalf("stderr must carry the original open error then the restore failure: %q", stderr)
	}
	assertLineOrder(t, stderr, errF2Open, restoreMsg)
	if err := os.Chmod(b.liveUCI, 0o600); err != nil {
		t.Fatal(err)
	}
	if lo := txnLeftovers(t, b.rroot); len(lo) != 0 {
		t.Fatalf(".restore.*/.prerestore.* left behind: %v", lo)
	}
	if raw, err := os.ReadFile(b.liveUCI); err != nil || string(raw) != "GEN2_NEW_UCI\n" {
		t.Fatalf("live UCI content changed: %q %v", raw, err)
	}
}
