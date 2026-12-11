package policy

import (
	"archive/tar"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// PR-G4 C2-c (blueprint part 2 C4-a/C4-b): Go successors of the Python
// safe-restore fault cases (28-item table rows 10, 14, 16, 17, 21, 25b). Each
// case replaces fault seams (internal/policy/faults.go) through the seam*
// helpers, which restore them with t.Cleanup; nothing runs in parallel.

// snapBox is the layout shared by the Python test_p03_/test_f10_ restore
// cases: a managed snapshot of three GEN1 files (cmd_create_snapshot with
// restore_root) and a live tree holding GEN2 versions of the same files.
type snapBox struct {
	f                          *tbEngineFixture
	arch, root, secDir         string
	liveUCI, liveCfg, liveLand string
	gen2                       map[string]string
}

func newSnapBox(t *testing.T) *snapBox {
	t.Helper()
	f := tbNewEngineFixture(t)
	tbWrite(t, f.uci, "GEN1_OLD_UCI\n", 0o644)
	tbWrite(t, f.cfg, "GEN1_OLD_CFG\n", 0o644)
	tbWrite(t, f.land, "GEN1_OLD_LAND\n", 0o644)
	if res := f.create(t, 1); res.Code != 0 {
		t.Fatalf("create-snapshot = (%d, %q)", res.Code, res.ErrText)
	}
	root, err := filepath.EvalSymlinks(f.rroot)
	if err != nil {
		t.Fatal(err)
	}
	b := &snapBox{f: f, arch: tbFindArchive(t, f.bdir), root: root}
	oc := filepath.Join(root, "etc", "openclash")
	b.secDir = filepath.Join(oc, "sec_providers")
	b.liveUCI = filepath.Join(root, "etc", "config", "openclash")
	b.liveCfg = filepath.Join(oc, "config", "OpenClash-v3.1.2-Final.yaml")
	b.liveLand = filepath.Join(b.secDir, "landing_nodes.yaml")
	if err := os.MkdirAll(filepath.Join(oc, "rule_provider"), 0o755); err != nil {
		t.Fatal(err)
	}
	b.gen2 = map[string]string{b.liveUCI: "GEN2_NEW_UCI\n", b.liveCfg: "GEN2_NEW_CFG\n", b.liveLand: "GEN2_NEW_LAND\n"}
	for p, body := range b.gen2 {
		tbWrite(t, p, body, 0o644)
	}
	return b
}

func (b *snapBox) restore() (string, int) {
	_, stderr, code := safeRestoreOutcome(b.f.bdir, b.arch, b.f.rroot, false)
	return stderr, code
}

func (b *snapBox) assertLive(t *testing.T, want map[string]string) {
	t.Helper()
	for p, body := range want {
		if raw, err := os.ReadFile(p); err != nil || string(raw) != body {
			t.Fatalf("live %s = %q (%v), want %q", p, raw, err, body)
		}
	}
}

func (b *snapBox) gen1() map[string]string {
	return map[string]string{b.liveUCI: "GEN1_OLD_UCI\n", b.liveCfg: "GEN1_OLD_CFG\n", b.liveLand: "GEN1_OLD_LAND\n"}
}

func assertNoTxnLeftovers(t *testing.T, root string) {
	t.Helper()
	if lo := txnLeftovers(t, root); len(lo) != 0 {
		t.Fatalf(".restore.*/.prerestore.* left behind: %v", lo)
	}
}

func seamRemove(t *testing.T, f func(name string) error) {
	t.Helper()
	real := fsRemove
	fsRemove = func(name string) error {
		if err := f(name); err != nil {
			return err
		}
		return real(name)
	}
	t.Cleanup(func() { fsRemove = real })
}

func isRestoreTmp(p string) bool { return strings.Contains(filepath.Base(p), ".restore.") }

// #10 test_hardening_blind_spots.py:388 (test_p2_safe_restore_unlinks_tmp_
// on_replace_failure_and_handles_empty_sha): empty .sha256 fails cleanly;
// with a valid digest and every rename failing, rc 1 and the restore root is
// left empty (no .restore.* temp, the created directories removed).
func TestTC_SafeRestore_RenameFailureUnlinksTmp(t *testing.T) {
	tmp := t.TempDir()
	bdir, rroot := filepath.Join(tmp, "baks"), filepath.Join(tmp, "root")
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rroot, 0o755); err != nil {
		t.Fatal(err)
	}
	arch := filepath.Join(bdir, "openclash-backup-20260101-000000.tar.gz")
	tbWriteTarGz(t, arch, withTestManifest(t, []tarSpec{{name: "etc/openclash/config/sample.yaml", typ: tar.TypeReg, body: "mixed-port: 7890\n", mode: 0o644}}))
	tbWrite(t, arch+".sha256", "   \n", 0o600)
	if _, stderr, code := safeRestoreOutcome(bdir, arch, rroot, false); code != 1 {
		t.Fatalf("empty .sha256 must return 1, got %d: %s", code, stderr)
	}
	tbWriteSHA(t, arch)
	renames := 0
	seamRename(t, func(string, string) error {
		renames++
		return errors.New("simulated replace failure")
	})
	_, stderr, code := safeRestoreOutcome(bdir, arch, rroot, false)
	if code != 1 || renames == 0 || !strings.Contains(stderr, "simulated replace failure") {
		t.Fatalf("rename failure = (%d, renames %d, %q)", code, renames, stderr)
	}
	if entries, err := os.ReadDir(rroot); err != nil || len(entries) != 0 {
		t.Fatalf("restore root must stay empty, got %v (%v)", entries, err)
	}
}

// #14 test_transaction_atomicity.py:388 (test_f10_multi_file_restore_mid_
// failure_rolls_back_same_generation_and_is_reentrant): the 2nd .restore.*
// rename fails -> every live file stays GEN2, the extra absent-target file
// stays, zero temps/backups; a retry without the fault restores GEN1 and
// revokes the extra file.
func TestTC_SafeRestore_MidCommitRenameFailRollsBackReentrant(t *testing.T) {
	b := newSnapBox(t)
	extraHR := filepath.Join(b.secDir, "high_risk_custom.yaml")
	tbWrite(t, extraHR, "GEN2_NEW_HR\n", 0o644)
	inject, calls := true, 0
	seamRename(t, func(o, _ string) error {
		if inject && isRestoreTmp(o) {
			calls++
			if calls == 2 {
				return errors.New("simulated mid-restore I/O failure")
			}
		}
		return nil
	})
	stderr, code := b.restore()
	if code != 1 || !strings.Contains(stderr, "多文件恢复中途失败，已回退至恢复前同一代: simulated mid-restore I/O failure") {
		t.Fatalf("mid-commit failure = (%d, %q)", code, stderr)
	}
	b.assertLive(t, b.gen2)
	assertNoTxnLeftovers(t, b.root)
	if raw, err := os.ReadFile(extraHR); err != nil || string(raw) != "GEN2_NEW_HR\n" {
		t.Fatalf("extra managed file must survive the rollback: %q %v", raw, err)
	}
	inject = false
	if stderr, code := b.restore(); code != 0 {
		t.Fatalf("re-entrant retry = (%d, %q)", code, stderr)
	}
	b.assertLive(t, b.gen1())
	if lexists(extraHR) {
		t.Fatalf("absent target not revoked on retry: %s", extraHR)
	}
	assertNoTxnLeftovers(t, b.root)
}

// #16 test_transaction_atomicity.py:562 (test_p03_safe_restore_chmod_failure_
// before_replace_rolls_back_cleanly): after the first .restore.* rename, the
// chmod of the next temp fails -> rc 1, all live files GEN2, zero leftovers.
func TestTC_SafeRestore_ChmodBeforeRenameFailRollsBack(t *testing.T) {
	b := newSnapBox(t)
	firstReplaced := false
	seamRename(t, func(o, _ string) error {
		if isRestoreTmp(o) {
			firstReplaced = true
		}
		return nil
	})
	seamChmod(t, func(p string, _ os.FileMode) error {
		if firstReplaced && isRestoreTmp(p) {
			return errors.New("simulated chmod failure before 2nd replace")
		}
		return nil
	})
	stderr, code := b.restore()
	if code != 1 || !strings.Contains(stderr, "simulated chmod failure before 2nd replace") {
		t.Fatalf("chmod before rename = (%d, %q)", code, stderr)
	}
	b.assertLive(t, b.gen2)
	assertNoTxnLeftovers(t, b.root)
}

// prerestoreBackups lists the original (non-.rb) .prerestore.* copies of p.
func prerestoreBackups(t *testing.T, p string) (orig, rb []string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(p))
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Base(p)
	for _, e := range entries {
		n := e.Name()
		switch {
		case strings.Contains(n, ".prerestore.rb."):
			rb = append(rb, n)
		case strings.HasPrefix(n, base+".prerestore."):
			orig = append(orig, filepath.Join(filepath.Dir(p), n))
		}
	}
	return orig, rb
}

// #17 test_transaction_atomicity.py:637 (test_p03_safe_restore_rollback_
// failure_returns_error_and_preserves_prerestore_backups): the 2nd .restore.*
// rename and every rollback rename fail -> rc 1, ROLLBACK_FAILED (primary
// fault first), the .prerestore.* copies of the GEN2 live files are kept.
func TestTC_SafeRestore_RollbackFailurePreservesPrerestore(t *testing.T) {
	b := newSnapBox(t)
	calls := 0
	seamRename(t, func(o, _ string) error {
		switch base := filepath.Base(o); {
		case strings.Contains(base, ".restore."):
			calls++
			if calls == 2 {
				return errors.New("simulated 2nd replace error")
			}
		case strings.Contains(base, ".prerestore."):
			return errors.New("simulated rollback replace error")
		}
		return nil
	})
	stderr, code := b.restore()
	if code != 1 {
		t.Fatalf("rollback failure must return 1, got %d: %s", code, stderr)
	}
	assertLineOrder(t, stderr, "ROLLBACK_FAILED: 多文件恢复失败(simulated 2nd replace error)", "simulated rollback replace error")
	preserved := 0
	for p := range b.gen2 {
		orig, _ := prerestoreBackups(t, p)
		for _, bak := range orig {
			raw, err := os.ReadFile(bak)
			if err != nil || !strings.Contains(string(raw), "GEN2_NEW_") {
				t.Fatalf("preserved backup %s = %q (%v)", bak, raw, err)
			}
			preserved++
		}
	}
	if preserved < 1 {
		t.Fatalf("expected .prerestore.* backups to be preserved on rollback failure")
	}
}

// #21 test_transaction_atomicity.py:1054 (test_p03_safe_restore_partial_
// rollback_preserves_all_original_prerestore_backups): the 3rd .restore.*
// rename fails and the 2nd rollback rename fails -> rc 1, exactly 2 rollback
// renames, ROLLBACK_FAILED, no .prerestore.rb.* temp, and every live file
// keeps exactly one original .prerestore.* copy with its GEN2 digest.
func TestTC_SafeRestore_PartialRollbackKeepsAllPrerestore(t *testing.T) {
	b := newSnapBox(t)
	want := map[string]string{}
	for p := range b.gen2 {
		sum, err := SHA256File(p)
		if err != nil {
			t.Fatal(err)
		}
		want[p] = sum
	}
	restores, rbs := 0, 0
	seamRename(t, func(o, _ string) error {
		switch base := filepath.Base(o); {
		case strings.Contains(base, ".restore."):
			restores++
			if restores == 3 {
				return errors.New("simulated 3rd restore replace fail")
			}
		case strings.Contains(base, ".prerestore.rb."):
			rbs++
			if rbs == 2 {
				return errors.New("simulated 2nd rollback replace fail")
			}
		}
		return nil
	})
	stderr, code := b.restore()
	if code != 1 || rbs != 2 || !strings.Contains(stderr, "ROLLBACK_FAILED") {
		t.Fatalf("partial rollback = (%d, rb renames %d, %q)", code, rbs, stderr)
	}
	for p, sum := range want {
		orig, rb := prerestoreBackups(t, p)
		if len(rb) != 0 || len(orig) != 1 {
			t.Fatalf("%s: rb temps %v, original backups %v (want 0 / 1)", p, rb, orig)
		}
		if got, err := SHA256File(orig[0]); err != nil || got != sum {
			t.Fatalf("%s backup digest %s (%v), want %s", p, got, err, sum)
		}
	}
}

// #25(b) test_transaction_atomicity.py:1491-1511, Go behaviour (E-1 row;
// safe_restore_txn.go restoreTempReadMode): the 0000 live file is backed up
// through the temporary owner-read chmod, then chmod back to 0000 fails ->
// rc 1, the error names the file, the original mode and the chmod failure;
// Phase A cleanup leaves zero .restore.*/.prerestore.*; live content intact.
func TestTC_SafeRestore_ZeroModeBackupChmodRestoreFailLoud(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 0000 mode semantics verified on Linux CI")
	}
	b := newSnapBox(t)
	if err := os.Chmod(b.liveUCI, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(b.liveUCI, 0o600) })
	opens := 0
	seamOpen(t, func(name string) error {
		if name == b.liveUCI {
			opens++
			if opens == 1 {
				return &os.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
			}
		}
		return nil
	})
	seamChmod(t, func(p string, m os.FileMode) error {
		if p == b.liveUCI && m == 0 {
			return errors.New("simulated restore-0000 chmod fail")
		}
		return nil
	})
	stderr, code := b.restore()
	if code != 1 || opens != 2 {
		t.Fatalf("mode restore failure = (%d, opens %d, %q)", code, opens, stderr)
	}
	want := "[safe-restore][ERR] 恢复写入异常: 恢复临时提权后的文件原权限失败 (" + b.liveUCI + " -> 0o0): simulated restore-0000 chmod fail"
	if !strings.Contains(stderr, want) {
		t.Fatalf("stderr must surface the chmod failure with the target path:\n%s", stderr)
	}
	if err := os.Chmod(b.liveUCI, 0o600); err != nil {
		t.Fatal(err)
	}
	b.assertLive(t, b.gen2)
	assertNoTxnLeftovers(t, b.root)
}
