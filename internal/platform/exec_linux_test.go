//go:build linux

package platform

import (
	"context"
	"errors"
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

// T-FLAKE-1: the child used to be `exec sleep 30`, whose argv matches the
// `pkill -f "sleep 30"` cleanup in internal/txn (sync_linux_test.go), and
// `go test ./...` runs packages concurrently: that pkill killed this child
// early, RunInherit then correctly reported the signal exit as
// code=-1 err=nil (ExitError.ExitCode() is -1 for a signal) at 33-160 ms.
// The child now has an argv no other test's pkill pattern matches, and the
// assertions pin the ctx path itself: err is the deadline, the cancel came
// no earlier than the deadline, and the child is gone (killed and reaped).
func TestRunInheritCtxCancelKills(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "slow")
	pidf := filepath.Join(d, "slow.pid")
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho $$ > '"+pidf+"'\nexec sleep 47\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	const deadline = 200 * time.Millisecond
	start := time.Now() // before the ctx: elapsed >= deadline once it fired
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	code, err := RunInherit(ctx, p, nil)
	el := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || code != -1 || el < deadline || el > 5*time.Second {
		t.Fatalf("cancel: code=%d err=%v elapsed=%v", code, err, el)
	}
	// err == DeadlineExceeded comes only from the ctx branch (Kill, then the
	// Wait returned). When the shell got to record its pid, it must be gone.
	b, rerr := os.ReadFile(pidf)
	if os.IsNotExist(rerr) || (rerr == nil && strings.TrimSpace(string(b)) == "") {
		t.Logf("child killed before recording its pid (elapsed %v)", el)
		return
	}
	pid, perr := strconv.Atoi(strings.TrimSpace(string(b)))
	if rerr != nil || perr != nil || pid <= 0 {
		t.Fatalf("child pid unreadable: %q %v %v", b, rerr, perr)
	}
	if kerr := syscall.Kill(pid, 0); !errors.Is(kerr, syscall.ESRCH) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("child %d still exists after ctx cancel: %v", pid, kerr)
	}
}
