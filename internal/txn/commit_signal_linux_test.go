//go:build linux

package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// P1-3 (design decision): INT/TERM landing in the commit window must not roll
// back; the commit tail completes atomically and the FIRST signal decides
// the exit code (130/143). Signals are fed through the Engine.Signals seam
// (same signalLoop/onSignal path as signal.Notify); commitHook only marks
// the instant the commit window is open.
func TestCommitWindowSignalExitCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		sigs []os.Signal
		want int
	}{
		{"INT", []os.Signal{syscall.SIGINT, syscall.SIGTERM}, ExitSIGINT},
		{"TERM", []os.Signal{syscall.SIGTERM, syscall.SIGINT}, ExitSIGTERM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBox(t)
			e, s := b.engine(true)
			defer e.Close()
			ch := make(chan os.Signal, 8)
			e.Signals = ch
			e.commitHook = func() {
				for _, sg := range tc.sigs {
					ch <- sg
				}
				deadline := time.Now().Add(2 * time.Second)
				for len(ch) > 0 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				time.Sleep(20 * time.Millisecond) // let onSignal record both
			}
			code := e.Apply(context.Background())
			t.Logf("commit-window %v: exit %d", tc.sigs, code)
			if code != tc.want {
				t.Fatalf("want %d, got %d\n%s", tc.want, code, s.text())
			}
			if isFile(filepath.Join(b.bdir, "pending")) || isFile(filepath.Join(b.bdir, "tx-state.json")) {
				t.Fatal("pending / tx-state.json must be finalized (removed)")
			}
			if ref := markerRef(filepath.Join(b.bdir, "last")); ref == "" || ref != e.tx.snapBase || !isFile(filepath.Join(b.bdir, ref)) {
				t.Fatalf("last must point at the new snapshot %q, got %q", e.tx.snapBase, ref)
			}
			initLog, _ := os.ReadFile(b.initLog)
			if string(initLog) != "stop\nstart\n" {
				t.Fatalf("no recovery init calls allowed, init log %q", initLog)
			}
			for _, bad := range []string{"APPLY_FAILED_RESTORED", "RESTORE_FAILED", "触发回滚", "忽略重复信号"} {
				if strings.Contains(s.text(), bad) {
					t.Fatalf("recovery path ran (%q)\n%s", bad, s.text())
				}
			}
			if !strings.Contains(shaFile(t, b.liveCfg), "NEW_CFG") || !strings.Contains(shaFile(t, b.liveLand), "NEW_LAND") {
				t.Fatal("live config must be the new generation")
			}
		})
	}
}
