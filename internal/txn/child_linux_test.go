//go:build linux

package txn

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// TestHelperGoApply is re-executed as a child process: a real Go `apply`
// with real signal handling, configured only through the existing CLI env
// seams. The probe/policy phase is a test-side seam (HELPER_PROBE is read
// here in test code, never by production code).
func TestHelperGoApply(t *testing.T) {
	if os.Getenv("HELPER_GO_APPLY") != "1" {
		t.Skip("helper")
	}
	e := &Engine{GenerationID: os.Getenv("HELPER_GENERATION"), Env: platform.LoadCLIEnv(), Run: platform.ExecRunner{},
		Log:    func(s string) { os.Stdout.WriteString("[homenet] " + s + "\n") },
		Warn:   func(s string) { os.Stderr.WriteString("[homenet][WARN] " + s + "\n") },
		Err:    func(s string) { os.Stderr.WriteString("[homenet][ERR] " + s + "\n") },
		RawErr: func(s string) { os.Stderr.WriteString(s) },
		Out:    func(s string) { os.Stdout.WriteString(s) },
		Probe: func(context.Context, string) (runtime.CoreIdentity, bool) {
			return runtime.CoreIdentity{PID: "mock", Ticks: "mock"}, os.Getenv("HELPER_PROBE") != "fail"
		},
		Verify: func(context.Context, string, runtime.CoreIdentity) bool { return true },
	}
	code := e.Apply(context.Background())
	os.Exit(code)
}

// environ exports the box as the bash/Go CLI env seams.
func (b *box) environ() []string {
	e := b.env()
	kv := map[string]string{
		"OPENCLASH_DIR": e.OpenClashDir, "SEC_DIR": e.SecDir, "RULE_DIR": e.RuleDir, "CONFIG_DIR": e.ConfigDir,
		"BACKUP_DIR": e.BackupDir, "STAGING_DIR": e.StagingDir, "HOMENET_ETC": b.etc,
		"HOMENET_SHARE_DIR": os.Getenv("HOMENET_SHARE_DIR"),
		"CORE_BIN":          e.CoreBin, "CACHE_DB": e.CacheDB, "MIN_FREE_MIB": "0", "PROBE_ATTEMPTS": "1",
		"OPENCLASH_INIT": e.OpenClashInit, "NETWORK_INIT": e.NetworkInit, "RESTORE_ROOT": e.RestoreRoot,
		"SNAPSHOT_ROOT": e.SnapshotRoot, "APPLY_ALLOW_NONROOT": "1", "APPLY_SETTLE_SECS": "0",
		"PROBE_SERVICE_CMD": "true", "RUNTIME_ACTIVE_CFG": e.RuntimeActiveCfg,
		"PATH": os.Getenv("PATH"),
	}
	out := []string{"HOME=" + os.Getenv("HOME")}
	for k, v := range kv {
		out = append(out, k+"="+v)
	}
	return out
}

func (b *box) startGoApply(extra ...string) (*exec.Cmd, *strings.Builder) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperGoApply$")
	cmd.Env = append(append(b.environ(), "HELPER_GO_APPLY=1", "HELPER_GENERATION="+b.gen), extra...)
	var buf strings.Builder
	cmd.Stdout, cmd.Stderr = &buf, &buf
	// Init stubs inherit the helper's stdio (as under bash); after kill -9 an
	// orphaned `sleep` may keep this capture pipe open, so bound Wait.
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		b.t.Fatal(err)
	}
	return cmd, &buf
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return -1
}

// waitInitLog blocks until the init stub logged verb (e.g. "start").
func (b *box) waitInitLog(verb string) {
	b.t.Helper()
	for i := 0; i < 400; i++ {
		if data, _ := os.ReadFile(b.initLog); strings.Contains(string(data), verb+"\n") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	b.t.Fatalf("init stub never saw %q", verb)
}

// slowFirstStart makes the first `start` block (a foreground child the
// signal must interrupt); later starts (recovery) succeed immediately.
func (b *box) slowFirstStart() {
	flag := filepath.Join(b.root, "started-once")
	b.setInit(`if [ "$1" = start ] && [ ! -f '` + flag + `' ]; then : > '` + flag + `'; exec sleep 30; fi; exit 0`)
}
