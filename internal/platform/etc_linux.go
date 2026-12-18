//go:build linux

package platform

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func privateOwner(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1 && int(st.Uid) == os.Geteuid()
}

func PrivateCacheDirectory(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && fi.Mode() == os.ModeDir|0700 && int(st.Uid) == os.Geteuid()
}

// Renaming a live provider cache into holding changes ctime but can
// preserve a very old mtime. Do not start its grace period too early.
func oldPrivateCache(fi os.FileInfo, cutoff time.Time) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && privateOwner(fi) && fi.ModTime().Before(cutoff) &&
		time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec)).Before(cutoff)
}

func SameRevision(a, b os.FileInfo) bool {
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && os.SameFile(a, b) && a.Size() == b.Size() && x.Mtim == y.Mtim && x.Ctim == y.Ctim
}

// AccessTime is fi's atime (fi.ModTime() if fi carries no Stat_t).
func AccessTime(fi os.FileInfo) time.Time {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(int64(st.Atim.Sec), int64(st.Atim.Nsec))
	}
	return fi.ModTime()
}

// TryLockFileNoFollow is TryLockFile for the v4 configuration lock: the lock
// path is opened with O_NOFOLLOW, so a symlink planted at .cfg.lock fails
// instead of creating or locking its target.
func TryLockFileNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock: %w", err)
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, ErrNotRegular
	} else if st.Mode() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			return nil, err
		}
	}
	if err := flockExclusiveNB(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
