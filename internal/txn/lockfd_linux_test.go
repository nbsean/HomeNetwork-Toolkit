//go:build linux

package txn

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The engine tx lock is opened by Go (platform.TryLockFile -> os.OpenFile,
// always O_CLOEXEC): init scripts and curl run by the engine never inherit
// .homenet.lock, so a daemon they leave behind cannot keep the engine lock.
func TestEngineLockFDIsCloseOnExec(t *testing.T) {
	bdir := t.TempDir()
	e, _ := newEngine(t, bdir)
	if !e.acquireLock() {
		t.Fatal("lock")
	}
	defer e.Close()
	lock := filepath.Join(bdir, ".homenet.lock")
	ents, _ := os.ReadDir("/proc/self/fd")
	found := false
	for _, ent := range ents {
		if target, _ := os.Readlink("/proc/self/fd/" + ent.Name()); target != lock {
			continue
		}
		found = true
		b, _ := os.ReadFile("/proc/self/fdinfo/" + ent.Name())
		for _, ln := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(ln, "flags:"); ok {
				flags, err := strconv.ParseUint(strings.TrimSpace(v), 8, 64)
				if err != nil || flags&0o2000000 == 0 {
					t.Fatalf("engine lock fd flags %q lack O_CLOEXEC", v)
				}
			}
		}
	}
	if !found {
		t.Fatal("engine lock fd not found in /proc/self/fd")
	}
	// A child (stand-in for an init script) sees no fd pointing at the lock.
	out, err := exec.Command("/bin/sh", "-c", "ls -l /proc/$$/fd").CombinedOutput()
	if err != nil || strings.Contains(string(out), lock) {
		t.Fatalf("child inherited the engine lock: %v\n%s", err, out)
	}
}
