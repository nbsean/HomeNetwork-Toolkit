//go:build linux

package surface

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestCLISignalCleansPrecheckTemp closes known difference #8 (PR-G4 C3):
// a SIGINT/SIGTERM while `sync` waits in the core precheck (outside any
// transaction, so the signal goroutine exits directly and no defer runs)
// must still remove the homenet-precheck.* temp dir, print the unchanged
// bash warning and exit 130 / 143.
func TestCLISignalCleansPrecheckTemp(t *testing.T) {
	for _, tc := range []struct {
		sig  syscall.Signal
		name string
		rc   int
	}{{syscall.SIGINT, "INT", 130}, {syscall.SIGTERM, "TERM", 143}} {
		t.Run(tc.name, func(t *testing.T) {
			b := newCLIBox(t)
			b.writeIntent(t)
			tmp := t.TempDir()
			pidFile := filepath.Join(b.root, "core.pid")
			core := filepath.Join(b.root, "core-stub")
			// sleep 53, not 30: internal/txn TestSyncWhileApplyHoldsLockExit1
			// runs `pkill -f "sleep 30"` while packages test in parallel and
			// would kill this stub early (same latent flake as T-FLAKE-1).
			os.WriteFile(core, []byte("#!/bin/sh\n[ \"$1\" = -v ] && { echo \"Mihomo Meta v1.19.34 linux amd64\"; exit 0; }\necho $$ > '"+pidFile+"'\nexec sleep 53\n"), 0o755)
			t.Cleanup(func() { killPidFile(pidFile) })
			cmd := exec.Command(os.Args[0], "sync")
			cmd.Env = append(append(os.Environ(), "SURFACE_TEST_AS_HOMENET=1"), b.env...)
			cmd.Env = append(cmd.Env, "CORE_BIN="+core, "TMPDIR="+tmp)
			var e bytes.Buffer
			cmd.Stderr = &e
			cmd.WaitDelay = time.Second
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if !waitFor(10*time.Second, func() bool { return len(precheckDirs(tmp)) == 1 && fileExists(pidFile) }) {
				cmd.Process.Kill()
				cmd.Wait()
				t.Fatalf("core precheck never started: dirs=%v err=%q", precheckDirs(tmp), e.String())
			}
			cmd.Process.Signal(tc.sig)
			cmd.Wait()
			if c := cmd.ProcessState.ExitCode(); c != tc.rc {
				t.Fatalf("rc=%d want %d err=%q", c, tc.rc, e.String())
			}
			if want := "[homenet][WARN] 收到中断信号 SIG" + tc.name + "，已清理临时文件并中止。"; !strings.Contains(e.String(), want) {
				t.Fatalf("warning missing: err=%q", e.String())
			}
			if left := precheckDirs(tmp); len(left) != 0 {
				t.Fatalf("homenet-precheck.* left behind: %v", left)
			}
		})
	}
}

func precheckDirs(dir string) []string {
	m, _ := filepath.Glob(filepath.Join(dir, "homenet-precheck.*"))
	return m
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Size() > 0
}

func waitFor(d time.Duration, ok func() bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return true
		}
	}
	return ok()
}

func killPidFile(p string) {
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 1 {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}
