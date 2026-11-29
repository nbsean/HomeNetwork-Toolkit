//go:build linux

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// daemonStub writes an init-script stub that backgrounds a grandchild
// (`sleep 5 &`, inheriting the script's stdout/stderr) and exits rc. The
// grandchild pid is reaped in Cleanup so it never outlives the test.
func daemonStub(t *testing.T, rc int) string {
	t.Helper()
	d := t.TempDir()
	pidf := filepath.Join(d, "grandchild.pid")
	p := filepath.Join(d, "init-stub")
	body := "#!/bin/sh\necho stub-out\necho stub-err >&2\nsleep 5 &\necho $! > '" + pidf + "'\nexit " + strconv.Itoa(rc) + "\n"
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if b, err := os.ReadFile(pidf); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	return p
}

const notStalled = 2500 * time.Millisecond

func TestRunInheritDaemonizingExit0Succeeds(t *testing.T) {
	p := daemonStub(t, 0)
	start := time.Now()
	code, err := RunInherit(context.Background(), p, []string{"start"})
	el := time.Since(start)
	t.Logf("RunInherit exit0+grandchild: code=%d err=%v elapsed=%v", code, err, el)
	if err != nil || code != 0 {
		t.Fatalf("want success, got code=%d err=%v", code, err)
	}
	if el > notStalled {
		t.Fatalf("stalled by grandchild: %v > %v", el, notStalled)
	}
}

func TestRunInheritExit1Fails(t *testing.T) {
	p := daemonStub(t, 1)
	start := time.Now()
	code, err := RunInherit(context.Background(), p, []string{"start"})
	el := time.Since(start)
	t.Logf("RunInherit exit1: code=%d err=%v elapsed=%v", code, err, el)
	if err != nil || code != 1 {
		t.Fatalf("want code 1, got code=%d err=%v", code, err)
	}
	if el > notStalled {
		t.Fatalf("stalled by grandchild: %v", el)
	}
}

// Capturing runner: a grandchild keeps the captured pipes open past the
// child's exit; after WaitDelay the real exit status must be reported.
func TestExecRunnerGrandchildHoldsPipeKeepsExitCode(t *testing.T) {
	for _, rc := range []int{0, 3} {
		p := daemonStub(t, rc)
		start := time.Now()
		out, _, code, err := ExecRunner{}.Run(context.Background(), p, []string{"start"}, nil)
		el := time.Since(start)
		t.Logf("ExecRunner exit%d+grandchild: code=%d err=%v elapsed=%v out=%q", rc, code, err, el, out)
		if err != nil || code != rc {
			t.Fatalf("exit %d: got code=%d err=%v", rc, code, err)
		}
		if !strings.Contains(string(out), "stub-out") {
			t.Fatalf("captured stdout lost: %q", out)
		}
		if el > childPipeWaitDelay+time.Second {
			t.Fatalf("exit %d: elapsed %v exceeds WaitDelay bound", rc, el)
		}
	}
}

func TestRunInheritCtxCancelKills(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "slow")
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	code, err := RunInherit(ctx, p, nil)
	if err == nil || code != -1 || time.Since(start) > 5*time.Second {
		t.Fatalf("cancel: code=%d err=%v elapsed=%v", code, err, time.Since(start))
	}
}
