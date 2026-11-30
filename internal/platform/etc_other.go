//go:build !linux

package platform

import (
	"os"
	"time"
)

func openNoFollow(path string) (*os.File, error) { return os.Open(path) }

// AccessTime falls back to the modification time off Linux.
func AccessTime(fi os.FileInfo) time.Time { return fi.ModTime() }

// TryLockFileNoFollow is unavailable off Linux.
func TryLockFileNoFollow(path string) (*os.File, error) { return nil, errLinuxOnly }
