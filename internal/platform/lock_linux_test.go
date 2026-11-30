//go:build linux

package platform

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// ownedFD hands AdoptLockFD (which wraps the number it is given and closes
// it on rejection, or via the returned file) a dup of f's fd, so f keeps sole
// ownership of its own number. Passing f.Fd() directly closed that number
// twice, the second time from f's Close or GC finalizer, when the number
// may already belong to a file another test has just opened. The dup shares
// f's open file description, so its flock state and Dev/Ino are f's.
func ownedFD(t *testing.T, f *os.File) uintptr {
	t.Helper()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return uintptr(fd)
}

func TestTryLockFileExclusiveAndRelease(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".homenet.lock")
	f, err := TryLockFile(p)
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	if _, err := TryLockFile(p); err != ErrLocked {
		t.Fatalf("second lock must be ErrLocked, got %v", err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("lock mode %o", fi.Mode().Perm())
	}
	f.Close()
	g, err := TryLockFile(p)
	if err != nil {
		t.Fatalf("relock after release: %v", err)
	}
	g.Close()
}

func TestFlockLockerSharesImplementation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	rel, err := FlockLocker{}.TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLockFile(p); err != ErrLocked {
		t.Fatalf("TryLockFile must see FlockLocker lock: %v", err)
	}
	rel()
	if _, err := (FlockLocker{}).TryLock(p); err != nil {
		t.Fatal(err)
	}
}

func TestTryLockFileUncreatableFailsClosed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "missing-dir", "x.lock")
	if _, err := TryLockFile(p); err == nil || err == ErrLocked {
		t.Fatalf("uncreatable lock path must fail with a hard error, got %v", err)
	}
}

func TestInteropWithFlockBinary(t *testing.T) {
	flock, err := exec.LookPath("flock")
	if err != nil {
		t.Skip("flock(1) not installed")
	}
	p := filepath.Join(t.TempDir(), "l")
	f, err := TryLockFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Command(flock, "-n", p, "true").Run() == nil {
		t.Fatal("bash flock -n acquired a lock held by Go")
	}
	f.Close()
	cmd := exec.Command(flock, "-n", p, "sleep", "2")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	// Poll until flock(1) holds the lock; once held, Go must see ErrLocked.
	for i := 0; i < 40; i++ {
		g, err := TryLockFile(p)
		if err == ErrLocked {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		g.Close()
		exec.Command("sleep", "0.05").Run()
	}
	t.Fatal("flock(1) lock never observed by Go")
}

func TestAdoptLockFDRejectsUnlockedFD(t *testing.T) {
	p := filepath.Join(t.TempDir(), "task.lock")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	g, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdoptLockFD(ownedFD(t, g), p); err == nil {
		t.Fatal("unlocked fd must be rejected")
	}
	f.Close()
}

func TestAdoptLockFDRejectsUnlockedFDWhileOtherHolds(t *testing.T) {
	p := filepath.Join(t.TempDir(), "task.lock")
	holder, err := TryLockFile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	g, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The probe alone would see EWOULDBLOCK; fdinfo must still reject.
	if _, err := AdoptLockFD(ownedFD(t, g), p); err == nil || !strings.Contains(err.Error(), "fdinfo") {
		t.Fatalf("probe must not be sufficient evidence, got %v", err)
	}
}

func TestAdoptLockFDRejectsOtherFile(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "task.lock")
	other := filepath.Join(d, "other.lock")
	if f, err := TryLockFile(p); err == nil {
		defer f.Close()
	}
	o, err := TryLockFile(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdoptLockFD(ownedFD(t, o), p); err == nil {
		t.Fatal("fd for another file must be rejected (Dev/Ino)")
	}
}

func TestAdoptLockFDAcceptsHeldFD(t *testing.T) {
	p := filepath.Join(t.TempDir(), "task.lock")
	f, err := TryLockFile(p)
	if err != nil {
		t.Fatal(err)
	}
	a, err := AdoptLockFD(ownedFD(t, f), p)
	if err != nil {
		t.Fatalf("held fd must be adopted: %v", err)
	}
	a.Close()
}

func TestProcStartTicks(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "5555"), 0o755)
	os.WriteFile(filepath.Join(d, "5555", "stat"), []byte("5555 (clash meta) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 112233 0 0\n"), 0o644)
	if v, ok := ProcStartTicks(d, "5555"); !ok || v != "112233" {
		t.Fatalf("got %q %v", v, ok)
	}
	os.WriteFile(filepath.Join(d, "5555", "stat"), []byte("5555 (clash_meta) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 badticks 0 0\n"), 0o644)
	if _, ok := ProcStartTicks(d, "5555"); ok {
		t.Fatal("non-numeric ticks must fail")
	}
	if _, ok := ProcStartTicks(d, "6666"); ok {
		t.Fatal("missing stat must fail")
	}
}

func TestWriteFileAtomicMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.json")
	if err := WriteFileAtomic(p, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Fatalf("temp debris: %v", ents)
	}
}
