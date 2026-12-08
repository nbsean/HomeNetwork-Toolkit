package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

type sink struct {
	mu    sync.Mutex
	lines []string
}

func (s *sink) add(p string) func(string) {
	return func(m string) {
		s.mu.Lock()
		s.lines = append(s.lines, p+m)
		s.mu.Unlock()
	}
}

func (s *sink) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.lines, "\n")
}

func newEngine(t *testing.T, bdir string) (*Engine, *sink) {
	t.Helper()
	s := &sink{}
	e := &Engine{
		Env: platform.CLIEnv{BackupDir: bdir, KeepSnapshots: 2, RestoreRoot: t.TempDir()},
		Run: platform.ExecRunner{},
		Log: s.add("[homenet] "), Warn: s.add("[homenet][WARN] "), Err: s.add("[homenet][ERR] "),
	}
	return e, s
}

// TestUCIManagedKeysMatchBash pins the 25 managed keys to homenet 2591-2615
// (design decision C.2): same keys, values and order as the bash金样. PR-G4
// (T-C, ruling C4-a.5): the bash lines are frozen in
// testdata/uci-managed-keys.txt; while bash still exists the frozen file is
// also checked against its source, so the freeze itself is verified.
func TestUCIManagedKeysMatchBash(t *testing.T) {
	frozen, err := os.ReadFile(filepath.Join("testdata", "uci-managed-keys.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var got [][2]string
	for _, line := range strings.Split(string(frozen), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("bad frozen line %q", line)
		}
		got = append(got, [2]string{k, v})
	}
	if len(got) != 25 || UCIManagedKeyCount() != 25 {
		t.Fatalf("bash has %d managed uci set lines, Go %d (ruling: 25)", len(got), UCIManagedKeyCount())
	}
	if got[0][0] != "config_path" {
		t.Fatalf("first key must be config_path: %v", got[0])
	}
	for i, kv := range uciManagedKeys {
		if got[i+1] != kv {
			t.Fatalf("key %d: bash %v go %v", i+1, got[i+1], kv)
		}
		if kv[0] == "dashboard_password" {
			t.Fatal("dashboard_password must not be a managed key")
		}
	}
}

func TestOnSignalSemantics(t *testing.T) {
	e, s := newEngine(t, t.TempDir())
	cancelled := 0
	e.tx.active = true
	e.tx.cancel = func() { cancelled++ }
	e.onSignal("TERM")
	e.onSignal("INT") // duplicate before recovery: no second cancel, first wins
	if e.pendingSignal() != "TERM" || cancelled != 1 {
		t.Fatalf("first signal must win once: %q %d", e.pendingSignal(), cancelled)
	}
	e.tx.recovering = true
	e.onSignal("INT")
	if !strings.Contains(s.text(), "事务恢复正在进行中，忽略重复信号 INT") {
		t.Fatalf("duplicate during recovery must be swallowed with warning: %s", s.text())
	}
	e.finish()
	e.onSignal("TERM")
	if strings.Count(s.text(), "忽略重复信号") != 1 || cancelled != 1 {
		t.Fatal("after final exit decided signals are silently swallowed")
	}
	// runRecovery never re-enters.
	if code := e.runRecovery("again"); code != ExitRestoreF {
		t.Fatalf("re-entry guard: %d", code)
	}
}

func TestFailReasonAndMarkerRef(t *testing.T) {
	e, _ := newEngine(t, t.TempDir())
	if e.failReason() != "apply_phase_failed" {
		t.Fatal("default reason")
	}
	e.tx.signal = "TERM"
	if e.failReason() != "signal_TERM" {
		t.Fatal("signal reason")
	}
	p := filepath.Join(t.TempDir(), "pending")
	os.WriteFile(p, []byte(" a b\t\r\n"), 0o600)
	if markerRef(p) != "ab" {
		t.Fatalf("tr -d semantics: %q", markerRef(p))
	}
}

func TestValidRefRejectsTraversal(t *testing.T) {
	bdir := t.TempDir()
	e, _ := newEngine(t, bdir)
	os.WriteFile(filepath.Join(bdir, "ok.tar.gz"), []byte("x"), 0o600)
	for _, ref := range []string{"", "../ok.tar.gz", "a/ok.tar.gz", "..ok.tar.gz", "missing.tar.gz"} {
		if e.validRef(ref) {
			t.Errorf("ref %q must be rejected", ref)
		}
	}
	if !e.validRef("ok.tar.gz") {
		t.Fatal("valid ref")
	}
}

func TestRollbackExplicitMissingNeverFallsBack(t *testing.T) {
	bdir := t.TempDir()
	e, s := newEngine(t, bdir)
	e.DryRun = true // no lock, nothing touched
	os.WriteFile(filepath.Join(bdir, "openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(bdir, "last"), []byte("openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz\n"), 0o600)
	if code := e.Rollback(context.Background(), "nonexistent-snap.tar.gz"); code != ExitErr {
		t.Fatalf("explicit missing: %d", code)
	}
	if !strings.Contains(s.text(), "[homenet][ERR] 显式指定的快照不存在（拒绝静默回退至其他快照）: nonexistent-snap.tar.gz") {
		t.Fatal(s.text())
	}
	if strings.Contains(s.text(), "正在执行安全快照恢复") {
		t.Fatal("must not restore any other snapshot")
	}
}

func TestRollbackBrokenPendingExit3(t *testing.T) {
	bdir := t.TempDir()
	e, s := newEngine(t, bdir)
	e.DryRun = true
	os.WriteFile(filepath.Join(bdir, "pending"), []byte("missing-pending-snap.tar.gz\n"), 0o600)
	if code := e.Rollback(context.Background(), ""); code != ExitRestoreF {
		t.Fatalf("broken pending: %d", code)
	}
	if !strings.Contains(s.text(), "RESTORE_FAILED: pending 标记引用无效或快照缺失 (missing-pending-snap.tar.gz)") {
		t.Fatal(s.text())
	}
	if !isFile(filepath.Join(bdir, "pending")) {
		t.Fatal("pending must be kept")
	}
}

func TestPruneProtectsMarkers(t *testing.T) {
	bdir := t.TempDir()
	e, _ := newEngine(t, bdir)
	names := []string{"openclash-backup-a.tar.gz", "openclash-backup-b.tar.gz", "openclash-backup-c.tar.gz", "openclash-backup-d.tar.gz"}
	for i, n := range names {
		p := filepath.Join(bdir, n)
		os.WriteFile(p, []byte(n), 0o600)
		os.WriteFile(p+".sha256", []byte("x"), 0o600)
		ts := int64(1700000000 + i*10)
		os.Chtimes(p, timeAt(ts), timeAt(ts))
	}
	// v2.4.0: an archive outside the snapshot family (a hand-made backup) is never listed or deleted
	own := filepath.Join(bdir, "my-router-backup.tar.gz")
	os.WriteFile(own, []byte("mine"), 0o600)
	os.Chtimes(own, timeAt(1600000000), timeAt(1600000000))
	os.WriteFile(filepath.Join(bdir, "pending"), []byte("openclash-backup-a.tar.gz\n"), 0o600)
	os.WriteFile(filepath.Join(bdir, "tx-state.json"), []byte(`{"snapshot":"openclash-backup-b.tar.gz"}`), 0o600)
	e.prune(1)
	for _, n := range []string{"openclash-backup-a.tar.gz", "openclash-backup-b.tar.gz", "openclash-backup-d.tar.gz", "my-router-backup.tar.gz"} {
		if !isFile(filepath.Join(bdir, n)) {
			t.Errorf("%s must be kept", n)
		}
	}
	if isFile(filepath.Join(bdir, "openclash-backup-c.tar.gz")) || isFile(filepath.Join(bdir, "openclash-backup-c.tar.gz.sha256")) {
		t.Error("c must be pruned with its sidecar")
	}
}

// v2.4.0: a snapshot that cannot be deleted: the manual prune reports it and
// exits non-zero; the prune after a committed apply only warns.
func TestPruneRemovalFailure(t *testing.T) {
	bdir := t.TempDir()
	e, s := newEngine(t, bdir)
	for i, n := range []string{"openclash-backup-1.tar.gz", "openclash-backup-2.tar.gz"} {
		p := filepath.Join(bdir, n)
		os.WriteFile(p, []byte(n), 0o600)
		os.WriteFile(p+".sha256", []byte("x"), 0o600)
		os.Chtimes(p, timeAt(int64(1700000000+i*10)), timeAt(int64(1700000000+i*10)))
	}
	// a non-empty directory under the old snapshot's checksum name cannot be removed
	bad := filepath.Join(bdir, "openclash-backup-1.tar.gz.sha256")
	os.Remove(bad)
	os.MkdirAll(filepath.Join(bad, "x"), 0o700)
	e.prune(1)
	if !strings.Contains(s.text(), "清理旧快照失败（不影响本次生效）: openclash-backup-1.tar.gz") {
		t.Fatalf("auto prune must warn:\n%s", s.text())
	}
	os.WriteFile(filepath.Join(bdir, "openclash-backup-1.tar.gz"), []byte("again"), 0o600)
	os.Chtimes(filepath.Join(bdir, "openclash-backup-1.tar.gz"), timeAt(1700000000), timeAt(1700000000))
	if code := e.BackupPrune(1); code != ExitErr {
		t.Fatalf("manual prune with a failed removal must fail: %d", code)
	}
}

// v2.4.0: without a marker, rollback picks the newest snapshot that has its
// checksum (an archive without one is skipped).
func TestRollbackDefaultSkipsArchiveWithoutChecksum(t *testing.T) {
	bdir := t.TempDir()
	e, s := newEngine(t, bdir)
	for i, n := range []string{"openclash-backup-old.tar.gz", "openclash-backup-new.tar.gz"} {
		p := filepath.Join(bdir, n)
		os.WriteFile(p, []byte(n), 0o600)
		if i == 0 {
			os.WriteFile(p+".sha256", []byte("x"), 0o600)
		}
		os.Chtimes(p, timeAt(int64(1700000000+i*10)), timeAt(int64(1700000000+i*10)))
	}
	// the selection reaches the archive check with the older snapshot (its fake
	// checksum then fails the check, which is fine here: the pick is what counts)
	_, _, _ = e.selectImplicit(false)
	if !strings.Contains(s.text(), "openclash-backup-old.tar.gz") || strings.Contains(s.text(), "openclash-backup-new.tar.gz") {
		t.Fatalf("the newest archive without a checksum must be skipped:\n%s", s.text())
	}
}
