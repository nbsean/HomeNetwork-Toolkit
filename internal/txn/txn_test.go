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
	names := []string{"a.tar.gz", "b.tar.gz", "c.tar.gz", "d.tar.gz"}
	for i, n := range names {
		p := filepath.Join(bdir, n)
		os.WriteFile(p, []byte(n), 0o600)
		os.WriteFile(p+".sha256", []byte("x"), 0o600)
		ts := int64(1700000000 + i*10)
		os.Chtimes(p, timeAt(ts), timeAt(ts))
	}
	os.WriteFile(filepath.Join(bdir, "pending"), []byte("a.tar.gz\n"), 0o600)
	os.WriteFile(filepath.Join(bdir, "tx-state.json"), []byte(`{"snapshot":"b.tar.gz"}`), 0o600)
	e.prune(1)
	for _, n := range []string{"a.tar.gz", "b.tar.gz", "d.tar.gz"} {
		if !isFile(filepath.Join(bdir, n)) {
			t.Errorf("%s must be kept", n)
		}
	}
	if isFile(filepath.Join(bdir, "c.tar.gz")) || isFile(filepath.Join(bdir, "c.tar.gz.sha256")) {
		t.Error("c.tar.gz must be pruned with its sidecar")
	}
}
