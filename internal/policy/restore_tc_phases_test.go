package policy

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// PR-G4 C2-c, continued: 28-item table rows 19, 20, 23, 24 (segments B/C),
// 26 and the E-1/E-2 安全收严差异 negatives. Fault seams are replaced only
// through the seam* helpers (t.Cleanup restore); nothing runs in parallel.

func skipNoPOSIX(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode/symlink semantics verified on Linux CI")
	}
}

func modeOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func failRestoreRenameTo(t *testing.T, base, msg string, hook func()) {
	t.Helper()
	seamRename(t, func(o, n string) error {
		if isRestoreTmp(o) && filepath.Base(n) == base {
			if hook != nil {
				hook()
			}
			return errors.New(msg)
		}
		return nil
	})
}

// #19 test_transaction_atomicity.py:794 (test_p03_safe_restore_type_conflict_
// dir_vs_symlink_both_directions_no_mutation), direction 1: the archive holds
// the directory etc/openclash/sec_providers, live it is a symlink -> rc 1,
// TYPE_CONFLICT, link/target/live UCI unchanged, zero leftovers.
func TestTC_SafeRestore_TypeConflictDirSymlinkNoMutation(t *testing.T) {
	skipNoPOSIX(t)
	f := tbNewEngineFixture(t)
	tbWrite(t, f.uci, "GEN1_OLD_UCI\n", 0o644)
	tbWrite(t, f.cfg, "GEN1_OLD_CFG\n", 0o644)
	tbWrite(t, f.land, "GEN1_OLD_LAND\n", 0o644)
	if res := f.create(t, 1); res.Code != 0 {
		t.Fatalf("create-snapshot = (%d, %q)", res.Code, res.ErrText)
	}
	liveUCI := filepath.Join(f.rroot, "etc", "config", "openclash")
	tbWrite(t, liveUCI, "GEN2_NEW_UCI\n", 0o644)
	keep := filepath.Join(f.rroot, "etc", "openclash", "real_sec_target", "keep.yaml")
	tbWrite(t, keep, "KEEP_TARGET\n", 0o644)
	secLink := filepath.Join(f.rroot, "etc", "openclash", "sec_providers")
	if err := os.Symlink("real_sec_target", secLink); err != nil {
		t.Fatal(err)
	}
	before := treeState(t, f.rroot)
	if _, stderr, code := f.restore(t, tbFindArchive(t, f.bdir), false); code != 1 || !strings.Contains(stderr, "TYPE_CONFLICT") {
		t.Fatalf("dir-vs-symlink = (%d, %q)", code, stderr)
	}
	if tgt, err := os.Readlink(secLink); err != nil || tgt != "real_sec_target" {
		t.Fatalf("sec_providers symlink changed: %q %v", tgt, err)
	}
	if d := diffTree(before, treeState(t, f.rroot)); len(d) != 0 {
		t.Fatalf("live tree changed: %v", d)
	}
	assertNoTxnLeftovers(t, f.rroot)
}

// #19 direction 2: the archive holds the symlink rule_provider/
// high_risk_custom.yaml, live it is a 0750 directory with content -> rc 1,
// TYPE_CONFLICT, directory/mode/content and live UCI unchanged.
func TestTC_SafeRestore_TypeConflictSymlinkVsDirNoMutation(t *testing.T) {
	skipNoPOSIX(t)
	f := tbNewEngineFixture(t)
	tbWrite(t, f.uci, "GEN1_OLD_UCI\n", 0o644)
	tbWrite(t, f.cfg, "GEN1_OLD_CFG\n", 0o644)
	tbWrite(t, f.land, "GEN1_OLD_LAND\n", 0o644)
	tbWrite(t, f.hr, "GEN1_OLD_HR\n", 0o644)
	if err := os.MkdirAll(filepath.Dir(f.link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../sec_providers/high_risk_custom.yaml", f.link); err != nil {
		t.Fatal(err)
	}
	if res := f.create(t, 1); res.Code != 0 {
		t.Fatalf("create-snapshot = (%d, %q)", res.Code, res.ErrText)
	}
	liveUCI := filepath.Join(f.rroot, "etc", "config", "openclash")
	tbWrite(t, liveUCI, "GEN2_NEW_UCI\n", 0o644)
	conflict := filepath.Join(f.rroot, "etc", "openclash", "rule_provider", "high_risk_custom.yaml")
	tbWrite(t, filepath.Join(conflict, "keep.txt"), "KEEP_DIR_CONTENT\n", 0o644)
	if err := os.Chmod(conflict, 0o750); err != nil {
		t.Fatal(err)
	}
	before := treeState(t, f.rroot)
	if _, stderr, code := f.restore(t, tbFindArchive(t, f.bdir), false); code != 1 || !strings.Contains(stderr, "TYPE_CONFLICT") {
		t.Fatalf("symlink-vs-dir = (%d, %q)", code, stderr)
	}
	if st, err := os.Lstat(conflict); err != nil || !st.IsDir() || st.Mode().Perm() != 0o750 {
		t.Fatalf("conflict dir changed: %v %v", st, err)
	}
	if d := diffTree(before, treeState(t, f.rroot)); len(d) != 0 {
		t.Fatalf("live tree changed: %v", d)
	}
	assertNoTxnLeftovers(t, f.rroot)
}

// #20 test_transaction_atomicity.py:919 (test_p03_safe_restore_final_chmod_
// failure_and_unlink_failure_consistency), segments A-C on one tree:
// A late sec_providers chmod failure -> rollback of files and modes;
// B pre-commit absent-target unlink failure -> rollback;
// C post-commit cleanup unlink failure -> rc 0 with POST_COMMIT_CLEANUP_WARN.
func TestTC_SafeRestore_LateChmodAndUnlinkFailures(t *testing.T) {
	b := newSnapBox(t)
	extraKeep := filepath.Join(b.secDir, "extra_keep.yaml")
	tbWrite(t, extraKeep, "KEEP_MODE\n", 0o644)
	if err := os.Chmod(b.secDir, 0o755); err != nil {
		t.Fatal(err)
	}
	failChmod := true
	seamChmod(t, func(p string, _ os.FileMode) error {
		if failChmod && p == b.liveLand {
			return errors.New("simulated final sec_providers chmod fail")
		}
		return nil
	})
	if stderr, code := b.restore(); code != 1 || !strings.Contains(stderr, "simulated final sec_providers chmod fail") {
		t.Fatalf("A late chmod = (%d, %q)", code, stderr)
	}
	b.assertLive(t, b.gen2)
	assertNoTxnLeftovers(t, b.root)
	if runtime.GOOS != "windows" && (modeOf(t, b.secDir) != 0o755 || modeOf(t, extraKeep) != 0o644) {
		t.Fatalf("A modes not rolled back: dir %v, extra_keep %v", modeOf(t, b.secDir), modeOf(t, extraKeep))
	}
	failChmod = false

	extraHR := filepath.Join(b.secDir, "high_risk_custom.yaml")
	tbWrite(t, extraHR, "GEN2_EXTRA_HR\n", 0o644)
	cacheDB := filepath.Join(b.root, "etc", "openclash", "cache.db")
	dangling := filepath.Join(b.root, "etc", "openclash", "rule_provider", "dangling.yaml")
	failRemove := map[string]string{extraHR: "simulated absent target unlink fail"}
	seamRemove(t, func(p string) error {
		if msg, ok := failRemove[p]; ok {
			return errors.New(msg)
		}
		return nil
	})
	if stderr, code := b.restore(); code != 1 || !strings.Contains(stderr, "simulated absent target unlink fail") {
		t.Fatalf("B absent unlink = (%d, %q)", code, stderr)
	}
	b.assertLive(t, b.gen2)
	assertNoTxnLeftovers(t, b.root)
	b.assertLive(t, map[string]string{extraHR: "GEN2_EXTRA_HR\n"})

	tbWrite(t, cacheDB, "STALE_CACHE\n", 0o644)
	failRemove = map[string]string{cacheDB: "simulated post-commit cleanup unlink fail"}
	if runtime.GOOS != "windows" {
		if err := os.Symlink("../sec_providers/nonexistent.yaml", dangling); err != nil {
			t.Fatal(err)
		}
		failRemove[dangling] = "simulated post-commit cleanup unlink fail"
	}
	stderr, code := b.restore()
	if code != 0 || !strings.Contains(stderr, "POST_COMMIT_CLEANUP_WARN") {
		t.Fatalf("C post-commit cleanup = (%d, %q)", code, stderr)
	}
	b.assertLive(t, b.gen1())
	assertNoTxnLeftovers(t, b.root)
	if lexists(extraHR) {
		t.Fatalf("C absent target not revoked: %s", extraHR)
	}
	if runtime.GOOS != "windows" && (modeOf(t, b.secDir) != 0o700 || modeOf(t, b.liveLand) != 0o600) {
		t.Fatalf("C modes not clamped: dir %v, landing %v", modeOf(t, b.secDir), modeOf(t, b.liveLand))
	}
}

// #23 test_transaction_atomicity.py:1199 (test_p03_safe_restore_preserves_
// 0000_mode_on_rollback_file_and_mode_only): path 1, a replaced 0000 file is
// rolled back to 0000 after the 2nd rename fails; path 2, a mode-only 0000
// file in sec_providers returns to 0000 after a later chmod fails.
func TestTC_SafeRestore_Preserves0000ModeOnRollback(t *testing.T) {
	skipNoPOSIX(t)
	b := newSnapBox(t)
	zero := filepath.Join(b.secDir, "aaa_zero_mode.yaml")
	tbWrite(t, zero, "ZERO_MODE_UNRELATED\n", 0o644)
	t.Cleanup(func() { _ = os.Chmod(b.liveUCI, 0o600); _ = os.Chmod(zero, 0o600) })
	if err := os.Chmod(b.liveUCI, 0o000); err != nil {
		t.Fatal(err)
	}
	renames, failRename := 0, true
	seamRename(t, func(o, _ string) error {
		if failRename && isRestoreTmp(o) {
			renames++
			if renames == 2 {
				return errors.New("simulated 2nd replace fail after 0000 file replaced")
			}
		}
		return nil
	})
	if stderr, code := b.restore(); code != 1 || modeOf(t, b.liveUCI) != 0 {
		t.Fatalf("path 1 = (%d, mode %v, %q)", code, modeOf(t, b.liveUCI), stderr)
	}
	if err := os.Chmod(b.liveUCI, 0o600); err != nil {
		t.Fatal(err)
	}
	b.assertLive(t, b.gen2)
	assertNoTxnLeftovers(t, b.root)
	failRename = false

	if err := os.Chmod(zero, 0o000); err != nil {
		t.Fatal(err)
	}
	seamChmod(t, func(p string, _ os.FileMode) error {
		if p == b.liveLand {
			return errors.New("simulated chmod fail on landing_nodes after 0000 file tightened")
		}
		return nil
	})
	if stderr, code := b.restore(); code != 1 || modeOf(t, zero) != 0 {
		t.Fatalf("path 2 = (%d, mode %v, %q)", code, modeOf(t, zero), stderr)
	}
	if err := os.Chmod(zero, 0o600); err != nil {
		t.Fatal(err)
	}
	b.assertLive(t, map[string]string{zero: "ZERO_MODE_UNRELATED\n"})
	assertNoTxnLeftovers(t, b.root)
}

// #24 segments B/C test_transaction_atomicity.py:1374-1414 (segment A is
// TestSafeRestore_F1_PhaseAFailureCleansTempsBackupsAndCreatedDirs): a
// Phase B rename failure on landing_nodes removes the created nested/empty
// dirs; when a stray file appears in a created dir, that dir is retained
// with CREATED_DIR_RETAINED and the clean one is still removed.
func TestTC_SafeRestore_FailureRemovesCreatedDirsKeepsNonEmpty(t *testing.T) {
	b := newRestoreBox(t)
	var hook func()
	failRestoreRenameTo(t, "landing_nodes.yaml", "simulated Phase B replace failure on landing_nodes", func() {
		if hook != nil {
			hook()
		}
	})
	live := map[string]string{b.liveUCI: "GEN2_NEW_UCI\n", b.liveCfg: "GEN2_NEW_CFG\n", b.liveLand: "GEN2_NEW_LAND\n", b.keepExisting: "KEEP_PREEXISTING\n"}
	stderr, code := b.restore()
	if code != 1 || lexists(b.newNested) || lexists(b.newEmpty) {
		t.Fatalf("B = (%d, nested %v, empty %v, %q)", code, lexists(b.newNested), lexists(b.newEmpty), stderr)
	}
	for p, want := range live {
		if raw, err := os.ReadFile(p); err != nil || string(raw) != want {
			t.Fatalf("B live %s = %q (%v)", p, raw, err)
		}
	}
	assertNoTxnLeftovers(t, b.rroot)

	stray := filepath.Join(b.newEmpty, "leaf", "stray.txt")
	hook = func() { tbWrite(t, stray, "UNEXPECTED_STRAY\n", 0o644) }
	stderr, code = b.restore()
	if code != 1 || !strings.Contains(stderr, "CREATED_DIR_RETAINED") || lexists(b.newNested) {
		t.Fatalf("C = (%d, nested %v, %q)", code, lexists(b.newNested), stderr)
	}
	if raw, err := os.ReadFile(stray); err != nil || string(raw) != "UNEXPECTED_STRAY\n" {
		t.Fatalf("C stray file must be kept: %q %v", raw, err)
	}
}

// #26 test_transaction_atomicity.py:1516 (test_p03_safe_restore_failure_
// preserves_external_tmp_named_file_in_created_dir): a foreign
// notes.tmp.keep written into a created dir during the failing Phase B is
// never removed by the cleanup; its dir is retained with
// CREATED_DIR_RETAINED and the clean created dir is removed.
func TestTC_SafeRestore_FailureKeepsForeignTmpNamedFile(t *testing.T) {
	b := newRestoreBox(t)
	ext := filepath.Join(b.newEmpty, "leaf", "notes.tmp.keep")
	failRestoreRenameTo(t, "landing_nodes.yaml", "simulated failure with external tmp-named file", func() {
		tbWrite(t, ext, "EXTERNAL_TMP_KEEP\n", 0o644)
	})
	stderr, code := b.restore()
	if code != 1 || !strings.Contains(stderr, "CREATED_DIR_RETAINED") || lexists(b.newNested) {
		t.Fatalf("foreign tmp = (%d, nested %v, %q)", code, lexists(b.newNested), stderr)
	}
	if raw, err := os.ReadFile(ext); err != nil || string(raw) != "EXTERNAL_TMP_KEEP\n" {
		t.Fatalf("foreign tmp-named file must be kept: %q %v", raw, err)
	}
}

// failSyncOn makes fsync fail for every file whose name contains marker.
func failSyncOn(t *testing.T, marker, msg string) {
	t.Helper()
	seamSync(t, func(name string) error {
		if strings.Contains(filepath.Base(name), marker) {
			return errors.New(msg)
		}
		return nil
	})
}

// E-1 安全收严差异 (safe_restore_txn.go captureFileUndo; ref
// secrets-engine.py:2369-2372 ignores the fsync error): a failing fsync of a
// .prerestore.* backup aborts Phase A -> rc 1, the error reported, the live
// tree byte-for-byte unchanged and zero .restore.*/.prerestore.* (F-1).
func TestTC_SafeRestore_E1_PrerestoreFsyncFailAborts(t *testing.T) {
	b := newRestoreBox(t)
	before := treeState(t, b.rroot)
	failSyncOn(t, ".prerestore.", "simulated ENOSPC on .prerestore fsync")
	stderr, code := b.restore()
	if code != 1 || !strings.Contains(stderr, "[safe-restore][ERR] 恢复写入异常: simulated ENOSPC on .prerestore fsync") {
		t.Fatalf("E-1 = (%d, %q)", code, stderr)
	}
	assertNoTxnLeftovers(t, b.rroot)
	if d := diffTree(before, treeState(t, b.rroot)); len(d) != 0 {
		t.Fatalf("live tree changed: %v", d)
	}
}

// E-2 安全收严差异 (safe_restore_txn.go writeStagedFile; ref :2433-2436
// ignores the fsync error): a failing fsync of a staged .restore.* temp
// aborts Phase A with the same guarantees as E-1.
func TestTC_SafeRestore_E2_StagedTmpFsyncFailAborts(t *testing.T) {
	b := newRestoreBox(t)
	before := treeState(t, b.rroot)
	failSyncOn(t, ".restore.", "simulated ENOSPC on .restore fsync")
	stderr, code := b.restore()
	if code != 1 || !strings.Contains(stderr, "[safe-restore][ERR] 恢复写入异常: simulated ENOSPC on .restore fsync") {
		t.Fatalf("E-2 = (%d, %q)", code, stderr)
	}
	assertNoTxnLeftovers(t, b.rroot)
	if d := diffTree(before, treeState(t, b.rroot)); len(d) != 0 {
		t.Fatalf("live tree changed: %v", d)
	}
}
