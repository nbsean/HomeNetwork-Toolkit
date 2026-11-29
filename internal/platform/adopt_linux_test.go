//go:build linux

package platform

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestHelperAdoptChild is re-executed as a child process: it adopts fd 3,
// reports via a marker file and holds the lock until the release file shows up.
func TestHelperAdoptChild(t *testing.T) {
	lock := os.Getenv("ADOPT_LOCK")
	if lock == "" {
		t.Skip("helper")
	}
	marker := os.Getenv("ADOPT_MARKER")
	f, err := AdoptLockFD(3, lock)
	if err != nil {
		os.WriteFile(marker, []byte("REJECT "+err.Error()), 0o600)
		os.Exit(7)
	}
	if fdFlags(t, 3)&syscall.FD_CLOEXEC == 0 {
		os.WriteFile(marker, []byte("ADOPTED-WITHOUT-CLOEXEC"), 0o600)
		os.Exit(8)
	}
	os.WriteFile(marker, []byte("ADOPTED"), 0o600)
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(os.Getenv("ADOPT_RELEASE")); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	f.Close()
	os.Exit(0)
}

func waitFile(t *testing.T, p string) string {
	t.Helper()
	for i := 0; i < 200; i++ {
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
			return string(b)
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", p)
	return ""
}

func startAdoptChild(t *testing.T, d string, fd *os.File) (*exec.Cmd, string, string) {
	t.Helper()
	marker, release := filepath.Join(d, "marker"), filepath.Join(d, "release")
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperAdoptChild$")
	cmd.Env = append(os.Environ(), "ADOPT_LOCK="+filepath.Join(d, "task.lock"), "ADOPT_MARKER="+marker, "ADOPT_RELEASE="+release)
	cmd.ExtraFiles = []*os.File{fd}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd, marker, release
}

func TestAdoptChildKeepsLockAfterParentCloses(t *testing.T) {
	d := t.TempDir()
	lock := filepath.Join(d, "task.lock")
	f, err := TryLockFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	cmd, marker, release := startAdoptChild(t, d, f)
	f.Close() // parent (task_start) returns and drops its copy
	if got := waitFile(t, marker); got != "ADOPTED" {
		t.Fatalf("child: %s", got)
	}
	if _, err := TryLockFile(lock); err != ErrLocked {
		t.Fatalf("child must still hold the lock after parent closed: %v", err)
	}
	os.WriteFile(release, []byte("x"), 0o600)
	cmd.Wait()
	g, err := TryLockFile(lock)
	if err != nil {
		t.Fatalf("lock must be free after child exit: %v", err)
	}
	g.Close()
}

func TestAdoptChildRejectsUnlockedFD(t *testing.T) {
	d := t.TempDir()
	lock := filepath.Join(d, "task.lock")
	f, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd, marker, _ := startAdoptChild(t, d, f)
	f.Close()
	err = cmd.Wait()
	if got := waitFile(t, marker); got == "ADOPTED" || err == nil {
		t.Fatalf("unlocked fd must be rejected: %s %v", got, err)
	}
}

func TestAdoptChildRejectsUnlockedFDWhileOtherHolds(t *testing.T) {
	d := t.TempDir()
	lock := filepath.Join(d, "task.lock")
	holder, err := TryLockFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	f, err := os.OpenFile(lock, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	cmd, marker, _ := startAdoptChild(t, d, f)
	f.Close()
	err = cmd.Wait()
	if got := waitFile(t, marker); got == "ADOPTED" || err == nil {
		t.Fatalf("probe alone must not be accepted: %s %v", got, err)
	}
}
