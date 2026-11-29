//go:build !linux

package platform

import "errors"

// FsSpace mirrors the os.statvfs fields the Python engine reads.
type FsSpace struct {
	BlockSize      uint64
	AvailableBytes uint64
}

// Statfs is unavailable off Linux (the engine targets OpenWrt/Linux only).
func Statfs(path string) (FsSpace, error) {
	return FsSpace{}, errors.New("statfs 仅在 Linux 目标上可用")
}
