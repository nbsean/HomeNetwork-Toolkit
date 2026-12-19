package platform

import (
	"os"
	"path/filepath"
	"testing"
)

// PR-ENV-CHECK: the doctor low-memory line defaults to 24 MiB (was 64,
// which fired on every 40-55 MiB router); an explicit MEM_WARN_MB still
// wins verbatim. The envcheck cache path is injected the same way on the
// CLI and the status side.
func TestMemWarnDefault24AndEnvCheckCache(t *testing.T) {
	t.Setenv("MEM_WARN_MB", "")
	t.Setenv("HOMENET_ENVCHECK_CACHE", "")
	e := LoadCLIEnv()
	if e.MemWarnMB != "24" || e.EnvCheckCache != DefaultEnvCheckCache || LoadPaths().EnvCheckCache != DefaultEnvCheckCache {
		t.Fatalf("defaults: MEM_WARN_MB=%q cache=%q/%q", e.MemWarnMB, e.EnvCheckCache, LoadPaths().EnvCheckCache)
	}
	t.Setenv("MEM_WARN_MB", "999999")
	t.Setenv("HOMENET_ENVCHECK_CACHE", "/x/env.json")
	if e = LoadCLIEnv(); e.MemWarnMB != "999999" || e.EnvCheckCache != "/x/env.json" || LoadPaths().EnvCheckCache != "/x/env.json" {
		t.Fatalf("overrides: %q %q", e.MemWarnMB, e.EnvCheckCache)
	}
}

func TestAvailableKBFreshAndFailClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "meminfo")
	t.Setenv("HOMENET_PROC_MEMINFO", path)
	if MeminfoPath() != LoadPaths().MeminfoPath {
		t.Fatal("memory readers must use the same source")
	}
	for _, tc := range []struct {
		data string
		want int
		ok   bool
	}{
		{"MemTotal: 65536 kB\nMemFree: 1024 kB\nMemAvailable: 40960 kB", 40960, true},
		{"MemTotal: 65536 kB\nMemFree: 1024 kB\n", 1024, true},
		{"MemTotal: 65536 kB\nMemAvailable: 0 kB\n", 0, true},
		{"MemAvailable: 65536 kB\n", 0, false},
		{"MemTotal: 65536 kB\nMemAvailable: 999999999999999999999999 kB\n", 0, false},
		{"MemTotal: 65536 kB\nMemFree: 65536 kB\nMemAvailable: invalid\n", 0, false},
		{"MemTotal: 65536 kB\nMemAvailable: -1 kB\n", 0, false},
	} {
		if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		if got, ok := AvailableKB(MeminfoPath()); got != tc.want || ok != tc.ok {
			t.Errorf("%q: got %d/%t", tc.data, got, ok)
		}
	}
}
