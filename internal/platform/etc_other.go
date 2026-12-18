//go:build !linux

package platform

import (
	"os"
	"time"
)

func openNoFollow(path string) (*os.File, error) { return os.Open(path) }

func privateOwner(os.FileInfo) bool               { return false }
func PrivateCacheDirectory(os.FileInfo) bool      { return false }
func oldPrivateCache(os.FileInfo, time.Time) bool { return false }
func SameRevision(a, b os.FileInfo) bool          { return false }

// AccessTime falls back to the modification time off Linux.
func AccessTime(fi os.FileInfo) time.Time { return fi.ModTime() }

// TryLockFileNoFollow is unavailable off Linux.
func TryLockFileNoFollow(path string) (*os.File, error) { return nil, errLinuxOnly }

func LockHeavy(dir string) (*os.File, error) { return nil, errLinuxOnly }
