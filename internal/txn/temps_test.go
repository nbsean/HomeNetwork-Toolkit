package txn

import (
	"os"
	"path/filepath"
	"testing"
)

// setTempRoot points os.TempDir at dir on every platform.
func setTempRoot(t *testing.T, dir string) {
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, dir)
	}
}

func registered(e *Engine) int {
	e.temps.mu.Lock()
	defer e.temps.mu.Unlock()
	return len(e.temps.dirs)
}

// TestTempRegistryRegisterAndRelease: newTempDir registers the populated
// dir, releaseTemp removes it from disk and from the registry (known
// difference #8, PR-G4 C3).
func TestTempRegistryRegisterAndRelease(t *testing.T) {
	setTempRoot(t, t.TempDir())
	e := &Engine{}
	var filled string
	dir, err := e.newTempDir("homenet-precheck.", func(d string) {
		filled = d
		os.WriteFile(filepath.Join(d, "x"), []byte("1"), 0o600)
	})
	if err != nil || dir != filled {
		t.Fatalf("newTempDir: dir=%q filled=%q err=%v", dir, filled, err)
	}
	if registered(e) != 1 {
		t.Fatalf("registered=%d, want 1", registered(e))
	}
	e.releaseTemp(dir)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("dir still present after release: %v", err)
	}
	if registered(e) != 0 {
		t.Fatalf("registered=%d after release, want 0", registered(e))
	}
}

// TestCleanupTempsRemovesRegisteredAndRefusesNew: CleanupTemps removes
// every registered dir, is idempotent and nil-safe, and afterwards
// newTempDir refuses to create anything (the process is exiting).
func TestCleanupTempsRemovesRegisteredAndRefusesNew(t *testing.T) {
	tmp := t.TempDir()
	setTempRoot(t, tmp)
	e := &Engine{}
	a, _ := e.newTempDir("homenet-precheck.", nil)
	b, _ := e.newTempDir("homenet-precheck.", nil)
	e.CleanupTemps()
	for _, d := range []string{a, b} {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Fatalf("%s survived CleanupTemps: %v", d, err)
		}
	}
	if registered(e) != 0 {
		t.Fatalf("registered=%d after CleanupTemps", registered(e))
	}
	if d, err := e.newTempDir("homenet-precheck.", nil); err == nil {
		t.Fatalf("newTempDir after CleanupTemps created %q", d)
	}
	if m, _ := filepath.Glob(filepath.Join(tmp, "homenet-precheck.*")); len(m) != 0 {
		t.Fatalf("left behind: %v", m)
	}
	e.CleanupTemps()
	var nilEngine *Engine
	nilEngine.CleanupTemps()
}

// TestPrecheckDirIsRegistered: the core precheck dir goes through the
// registry, so CleanupTemps reaches it while the precheck is running.
func TestPrecheckDirIsRegistered(t *testing.T) {
	tmp := t.TempDir()
	setTempRoot(t, tmp)
	e := &Engine{}
	dir, err := e.precheckDir("", "")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(dir) != filepath.Clean(tmp) || registered(e) != 1 {
		t.Fatalf("dir=%q registered=%d", dir, registered(e))
	}
	for _, sub := range []string{"sec_providers", "rule_provider"} {
		if st, err := os.Stat(filepath.Join(dir, sub)); err != nil || !st.IsDir() {
			t.Fatalf("%s missing: %v", sub, err)
		}
	}
	e.CleanupTemps()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("precheck dir survived CleanupTemps: %v", err)
	}
}
