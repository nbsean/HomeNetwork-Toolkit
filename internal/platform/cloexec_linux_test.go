//go:build linux

package platform

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func fdFlags(t *testing.T, fd uintptr) uintptr {
	t.Helper()
	fl, _, e := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
	if e != 0 {
		t.Fatalf("F_GETFD: %v", e)
	}
	return fl
}

// TestSetCloseOnExecSetsFlag: an fd without FD_CLOEXEC (like one inherited
// via ExtraFiles) gets the flag, and the read-back confirms it.
func TestSetCloseOnExecSetsFlag(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "x"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd := f.Fd()
	if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_SETFD, 0); e != 0 {
		t.Fatalf("clear: %v", e)
	}
	if fdFlags(t, fd)&syscall.FD_CLOEXEC != 0 {
		t.Fatal("precondition: flag must be cleared")
	}
	if err := setCloseOnExec(fd); err != nil {
		t.Fatalf("setCloseOnExec: %v", err)
	}
	if fdFlags(t, fd)&syscall.FD_CLOEXEC == 0 {
		t.Fatal("FD_CLOEXEC not set")
	}
}

// TestSetCloseOnExecFailureIsReported: fcntl on a closed fd must return an
// error (the old syscall.CloseOnExec silently ignored it).
func TestSetCloseOnExecFailureIsReported(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "x"))
	if err != nil {
		t.Fatal(err)
	}
	fd := f.Fd()
	f.Close()
	if err := setCloseOnExec(fd); err == nil {
		t.Fatal("closed fd must fail")
	}
}
