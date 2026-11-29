//go:build linux

package platform

import (
	"os"
	"strconv"
	"testing"
)

func TestProcAliveSelfAndMismatch(t *testing.T) {
	pid, st, ok := SelfStartTicks()
	if !ok || pid != os.Getpid() {
		t.Fatalf("SelfStartTicks %d %q %v", pid, st, ok)
	}
	if !ProcAlive(pid, st) {
		t.Fatal("self must be alive")
	}
	if ProcAlive(pid, st+"1") || ProcAlive(0, st) || ProcAlive(pid, "") {
		t.Fatal("starttime mismatch / bad pid must be gone")
	}
}

func TestProcArgvRunning(t *testing.T) {
	if r, c := ProcArgvRunning(os.Args[0]); !r || !c {
		t.Fatal("own argv[0] must be found")
	}
	if r, c := ProcArgvRunning("__task-run", "t-no-such-"+strconv.Itoa(os.Getpid())); r || !c {
		t.Fatalf("phantom argv: running=%v conclusive=%v", r, c)
	}
	// Adjacent whole elements only: a substring or a split pair never matches.
	if argvContains([]string{"__task-run", "x-id-y"}, []string{"__task-run", "id"}) ||
		argvContains([]string{"x__task-run", "id"}, []string{"__task-run", "id"}) ||
		argvContains([]string{"__task-run", "other", "id"}, []string{"__task-run", "id"}) {
		t.Fatal("argvContains must not substring-match")
	}
	if !argvContains([]string{"a", "__task-run", "x"}, []string{"__task-run", "x"}) || argvContains([]string{"__task-run"}, []string{"__task-run", "x"}) {
		t.Fatal("argvContains")
	}
}
