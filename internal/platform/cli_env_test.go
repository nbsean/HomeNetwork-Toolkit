package platform

import "testing"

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
