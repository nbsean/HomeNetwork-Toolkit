//go:build !linux

package platform

import (
	"errors"
	"os"
)

var errLinuxOnly = errors.New("仅在 Linux 目标上可用")

// TryLockFile is unavailable off Linux (the engine targets OpenWrt/Linux).
func TryLockFile(path string) (*os.File, error) { return nil, errLinuxOnly }

// AdoptLockFD is unavailable off Linux.
func AdoptLockFD(fd uintptr, path string) (*os.File, error) { return nil, errLinuxOnly }

// SpawnDetached is unavailable off Linux.
func SpawnDetached(path string, args, env []string, extra []*os.File) (int, error) {
	return 0, errLinuxOnly
}

// SetUmask077 is a no-op off Linux.
func SetUmask077() {}
