//go:build !linux

package platform

import "os"

func openNoFollow(path string) (*os.File, error) { return os.Open(path) }

// TryLockFileNoFollow is unavailable off Linux.
func TryLockFileNoFollow(path string) (*os.File, error) { return nil, errLinuxOnly }
