//go:build linux

package platform

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
)

// flockExclusiveNB is the single flock(2) implementation shared by the engine
// tx lock (FlockLocker), the task slot lock (TryLockFile) and the adoption
// probe. LOCK_EX|LOCK_NB interoperates with bash `flock -n 9`.
func flockExclusiveNB(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == syscall.EINTR {
			continue
		}
		if err == syscall.EWOULDBLOCK {
			return ErrLocked
		}
		return err
	}
}

// TryLockFile opens (creating 0600 if needed, append mode like bash `9>>`)
// the lock file and takes a non-blocking exclusive flock on it. The returned
// file owns the lock; closing it (or process exit) releases it. The lock is
// never derived from environment variables.
func TryLockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	_ = f.Chmod(0o600)
	if err := flockExclusiveNB(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// AdoptLockFD validates an inherited lock fd (ExtraFiles) before a task
// runner may act. Ruling C2-3: all three are hard checks; if any one fails
// the fd is rejected (fail closed), and there is no probe-only fallback:
//  1. fstat(fd) Dev/Ino equals stat(path) (fd points at the expected file);
//  2. /proc/self/fdinfo/<fd> has a lock: line with FLOCK and WRITE fields.
//     This is the primary evidence that *this* fd holds the lock (the kernel
//     lists only this description's own locks; unreadable fdinfo counts as
//     "not held"; pid and dev:ino are not compared);
//  3. an independent probe flock(LOCK_EX|LOCK_NB) on path returns
//     EWOULDBLOCK. Still mandatory, but it only proves that *someone* holds
//     the lock, so on its own it would not prove this fd is the holder.
func AdoptLockFD(fd uintptr, path string) (*os.File, error) {
	f := os.NewFile(fd, "task.lock")
	if f == nil {
		return nil, errors.New("inherited lock fd invalid")
	}
	if err := adoptChecks(f, fd, path); err != nil {
		f.Close()
		return nil, err
	}
	// The inherited fd arrives without FD_CLOEXEC; without it every child
	// of the runner (curl, init scripts and any daemon they leave behind)
	// would inherit task.lock and keep the task slot held after the runner
	// is gone. syscall.CloseOnExec has no error result, so fcntl(2) is
	// called directly; a failure rejects the adoption (fail closed).
	if err := setCloseOnExec(fd); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// setCloseOnExec sets FD_CLOEXEC with fcntl(F_SETFD) and reads it back with
// F_GETFD, so an fd that silently kept the flag cleared is also rejected.
func setCloseOnExec(fd uintptr) error {
	if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_SETFD, syscall.FD_CLOEXEC); e != 0 {
		return fmt.Errorf("fcntl F_SETFD FD_CLOEXEC: %w", e)
	}
	flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
	if e != 0 {
		return fmt.Errorf("fcntl F_GETFD: %w", e)
	}
	if flags&syscall.FD_CLOEXEC == 0 {
		return errors.New("FD_CLOEXEC not set on adopted lock fd")
	}
	return nil
}

func adoptChecks(f *os.File, fd uintptr, path string) error {
	if err := sameFile(f, path); err != nil {
		return err
	}
	b, err := os.ReadFile("/proc/self/fdinfo/" + strconv.FormatUint(uint64(fd), 10))
	if err != nil {
		return fmt.Errorf("fdinfo unreadable: %w", err)
	}
	if !FdinfoHoldsFlockWrite(string(b)) {
		return errors.New("inherited fd does not hold the flock (fdinfo)")
	}
	return probeLockHeld(path)
}

func sameFile(f *os.File, path string) error {
	var a, b syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &a); err != nil {
		return fmt.Errorf("fstat inherited fd: %w", err)
	}
	if err := syscall.Stat(path, &b); err != nil {
		return fmt.Errorf("stat lock path: %w", err)
	}
	if a.Dev != b.Dev || a.Ino != b.Ino {
		return errors.New("inherited fd does not point at the task lock file")
	}
	return nil
}

func probeLockHeld(path string) error {
	p, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return fmt.Errorf("open lock probe: %w", err)
	}
	defer p.Close()
	switch err := flockExclusiveNB(p); err {
	case ErrLocked:
		return nil
	case nil:
		return errors.New("lock probe acquired the lock: nobody holds it")
	default:
		return fmt.Errorf("lock probe: %w", err)
	}
}

// LockHeavy serializes inspection, rule conversion and core preflight across
// processes. Lock the existing config directory without creating a flash file.
// The config write lock remains independent.
func LockHeavy(dir string) (*os.File, error) {
	f, e := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	if e = flockExclusiveNB(f); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
