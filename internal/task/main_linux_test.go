//go:build linux

package task

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// TestMain doubles as the test runner image: Start spawns os.Args[0] with
// argv [__task-run <id>], exactly like the production binary. Behaviour is
// chosen by TASK_TEST_* variables read only here, in test code.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == RunnerArg {
		applyTestWindDown()
		var dl time.Duration
		if ms, err := strconv.Atoi(os.Getenv("TASK_TEST_DEADLINE_MS")); err == nil {
			dl = time.Duration(ms) * time.Millisecond
		}
		code := Run(RunSpec{Dir: os.Getenv("TASK_TEST_DIR"), TaskID: os.Args[2], LockFD: LockFD, Resolve: testResolve, Deadline: dl})
		if p := os.Getenv("TASK_TEST_EXIT_MARK"); p != "" {
			_ = os.WriteFile(p, []byte("exited"), 0o600)
		}
		os.Exit(code)
	}
	if os.Getenv("TASK_TEST_STARTER") == "1" {
		os.Exit(starterMain())
	}
	os.Exit(m.Run())
}

// starterMain mimics the rpcd process: Start, print one JSON line, exit.
func starterMain() int {
	exe, _ := os.Executable()
	rec, err := Start(StartSpec{Dir: os.Getenv("TASK_TEST_DIR"), Action: "probe", Exe: exe, Env: os.Environ()})
	if err != nil {
		fmt.Println(`{"ok":false}`)
		return 0
	}
	b, _ := json.Marshal(map[string]string{"task_id": rec.TaskID})
	fmt.Println(string(b))
	return 0
}

const (
	canaryPW  = "CANARYPW8x7Q2Lm"
	canaryURL = "CANARYURLsecret9"
)

// canaryPAT is assembled at run time so the repository secret scan never
// sees a PAT-shaped literal in source.
var canaryPAT = "gh" + "p_" + "CANARYabcdefghijklmnopqrstu"

func testResolve(action string, params map[string]string) (Action, bool) {
	if action != "probe" && action != "rollback" && action != "sync" && action != "apply" {
		return nil, false
	}
	return behaviour(os.Getenv("TASK_TEST_BEHAVIOR"), params), true
}

func behaviour(name string, params map[string]string) Action {
	return func(ctx context.Context, log io.Writer) Result {
		switch name {
		case "sleep":
			fmt.Fprintln(log, "sleeping")
			select {
			case <-ctx.Done():
			case <-time.After(30 * time.Second):
			}
			return Result{ExitCode: 0}
		case "stdio":
			for _, fd := range []string{"0", "1", "2"} {
				l, _ := os.Readlink("/proc/self/fd/" + fd)
				fmt.Fprintf(log, "fd%s=%s\n", fd, l)
			}
			return Result{}
		case "canary":
			fmt.Fprintf(log, "password: %s\n", canaryPW)
			fmt.Fprintf(log, "fetch https://user:x@example.invalid/%s ok\n", canaryURL)
			fmt.Fprintf(log, "pat %s used\n", canaryPAT)
			fmt.Fprintf(log, "Authorization: Basic %s\n", canaryPW)
			return Result{ExitCode: 1, Reason: "token=" + canaryPW, ResultCode: "E_X"}
		case "many":
			for i := 0; i < 50; i++ {
				fmt.Fprintf(log, "line-%02d %0300d\n", i, 0)
			}
			return Result{ExitCode: 0, GenerationID: "gen-1"}
		case "deaf":
			// ignores cancellation and holds a second flock (stand-in for the
			// engine tx lock) until the process dies.
			if l, err := platformTryLockFile(os.Getenv("TASK_TEST_EXTRA_LOCK")); err == nil {
				heldLock = l // kept reachable: a finalizer must not drop the flock
			}
			fmt.Fprintln(log, "deaf")
			time.Sleep(time.Hour)
			return Result{}
		case "slowstop":
			<-ctx.Done()
			time.Sleep(200 * time.Millisecond)
			return Result{ExitCode: 2, ResultCode: "APPLY_FAILED_RESTORED"}
		case "fdflags":
			b, _ := os.ReadFile("/proc/self/fdinfo/3")
			for _, ln := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(ln, "flags:") {
					fmt.Fprintln(log, strings.TrimSpace(strings.TrimPrefix(ln, "flags:")))
				}
			}
			return Result{}
		case "exit2":
			return Result{ExitCode: 2, ResultCode: "APPLY_FAILED_RESTORED"}
		case "exit3":
			return Result{ExitCode: 3, ResultCode: "RESTORE_FAILED"}
		case "panic":
			panic("boom")
		case "params":
			fmt.Fprintln(log, "snapshot="+params["snapshot"])
		}
		return Result{}
	}
}

// applyTestWindDown shrinks the in-package wind-down table for the runner
// child only (test code; production has no such knob).
func applyTestWindDown() {
	if ms, err := strconv.Atoi(os.Getenv("TASK_TEST_WINDDOWN_MS")); err == nil {
		for i := range actionLimits {
			if actionLimits[i].windDown > 0 {
				actionLimits[i].windDown = time.Duration(ms) * time.Millisecond
			}
		}
	}
}

func platformTryLockFile(p string) (*os.File, error) { return platform.TryLockFile(p) }

// heldLock pins the deaf action's flock for the life of the process.
var heldLock *os.File
