//go:build linux

package txn

import (
	"context"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// PR-G4 C5: TestGoPendingRecoveredByBash / TestBashPendingRecoveredByGo
// (bash<->Go co-existence contract) are retired with the bash homenet
// (ruling C4-a.1 / 5 D3); see tests/go_port_map.tsv.

// TestHelperSnapRSS runs in a fresh child: only createSnapshot +
// restoreSnapshot on the parent's 20 MiB fixture, under the CLI memory limit
// (64 MiB), then reports this process's maxrss.
func TestHelperSnapRSS(t *testing.T) {
	if os.Getenv("HELPER_SNAP_RSS") != "1" {
		t.Skip("helper")
	}
	debug.SetMemoryLimit(64 << 20)
	e := &Engine{Env: platform.LoadCLIEnv(), Run: platform.ExecRunner{},
		Log: func(string) {}, Warn: func(string) {}, Err: func(string) {}, RawErr: func(string) {}, Out: func(string) {}}
	snap := e.createSnapshot()
	if snap == "" {
		os.Exit(5)
	}
	os.WriteFile(os.Getenv("TARGET_CFG"), []byte("mixed-port: 1\n"), 0o600)
	if !e.restoreSnapshot(context.Background(), snap) {
		os.Exit(6)
	}
	os.WriteFile(os.Getenv("HELPER_RSS_OUT"), []byte(strconv.FormatInt(platform.PeakRSSKiB(), 10)), 0o600)
	os.Exit(0)
}

// 20 MiB snapshot: create + restore succeed in an isolated process and its
// maxrss is within blueprint §1.3 (≤64 MiB).
func TestTwentyMiBSnapshotRestoreMaxRSS(t *testing.T) {
	if raceEnabled {
		t.Skip("maxrss budget is enforced by the non-race go test step; -race shadow memory inflates RSS")
	}
	b := newBox(t)
	big, err := os.OpenFile(b.liveCfg, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<20)
	for i := 0; i < 20; i++ {
		rand.Read(chunk)
		big.Write(chunk)
	}
	big.Close()
	want := b.liveSHAs()
	rssOut := filepath.Join(t.TempDir(), "rss")
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSnapRSS$")
	cmd.Env = append(b.environ(), "HELPER_SNAP_RSS=1", "HELPER_RSS_OUT="+rssOut)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child create+restore failed: %v\n%s", err, out)
	}
	if b.liveSHAs() != want {
		t.Fatal("20 MiB restore mismatch")
	}
	raw, _ := os.ReadFile(rssOut)
	rss, _ := strconv.ParseInt(string(raw), 10, 64)
	t.Logf("peak RSS VmHWM (isolated child) after 20 MiB create+restore: %d KiB (limit 65536 KiB)", rss)
	if rss <= 0 || rss > 64<<10 {
		t.Errorf("maxrss %d KiB exceeds 64 MiB", rss)
	}
}
