//go:build linux

package platform

import "syscall"

// FsSpace mirrors the os.statvfs fields the Python engine reads.
type FsSpace struct {
	BlockSize      uint64
	AvailableBytes uint64
}

// Statfs returns the filesystem block size and available bytes for path with
// the same byte semantics as Python os.statvfs: block = f_frsize or f_bsize
// or 4096, available = f_bavail * block. Field widths differ between
// linux/amd64 and linux/arm64, so every conversion is explicit uint64.
func Statfs(path string) (FsSpace, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return FsSpace{}, err
	}
	frsize := int64(st.Frsize)
	if frsize <= 0 {
		frsize = int64(st.Bsize)
	}
	block := uint64(frsize)
	if block == 0 {
		block = 4096
	}
	return FsSpace{
		BlockSize:      block,
		AvailableBytes: uint64(st.Bavail) * block,
	}, nil
}
