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
	}
	_ = f.Chmod(0o600)
	if err := flockExclusiveNB(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
