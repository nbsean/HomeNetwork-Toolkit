package policy

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// cmdCheckSpace ports cmd_check_space: statvfs block accounting with the
// same rounding as Python (per-file rounded up to one filesystem block,
// inode-deduplicated), fail-closed when free space is insufficient.
func cmdCheckSpace(targetDir string, minFreeMiB int, sourcePaths []string) Result {
	msg, code := checkSpaceMessage(targetDir, minFreeMiB, sourcePaths)
	return Result{ErrText: msg, Code: code}
}

// checkSpaceMessage returns the exact stderr text plus exit code; both the
// check-space subcommand and create-snapshot consume it (Python redirects the
// stdout of check_space into stderr, so everything is stderr text).
func checkSpaceMessage(targetDir string, minFreeMiB int, sourcePaths []string) (string, int) {
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return err.Error() + "\n", 1
	}
	fs, err := platform.Statfs(targetDir)
	if err != nil {
		return err.Error() + "\n", 1
	}
	required := spaceRequiredBytes(minFreeMiB, sourcePaths, fs.BlockSize)
	if required > 0 && uint64(required) > fs.AvailableBytes {
		return fmt.Sprintf(
			"[secrets-engine][ERR] 快照空间不足: 需要 %d 字节，可用 %d 字节（目录: %s）\n",
			required, fs.AvailableBytes, targetDir), 1
	}
	return fmt.Sprintf("SPACE_OK required=%d available=%d\n", required, fs.AvailableBytes), 0
}

// spaceRequiredBytes mirrors cmd_check_space's accounting: every file is
// rounded up to one filesystem block and deduplicated by inode; os.walk lists
// symlinked directories but never follows them.
func spaceRequiredBytes(minFreeMiB int, sourcePaths []string, block uint64) int64 {
	required := int64(minFreeMiB+1) * 1024 * 1024
	var seen []os.FileInfo

	addFile := func(path string) {
		st, err := os.Stat(path)
		if err != nil {
			return
		}
		for _, old := range seen {
			if os.SameFile(old, st) {
				return
			}
		}
		seen = append(seen, st)
		size := st.Size()
		if size < 0 {
			size = 0
		}
		required += ((size + int64(block) - 1) / int64(block)) * int64(block)
	}

	var walk func(root string)
	walk = func(root string) {
		entries, err := os.ReadDir(root)
		if err != nil {
			return
		}
		for _, e := range entries {
			p := filepath.Join(root, e.Name())
			lst, err := os.Lstat(p)
			if err != nil {
				continue
			}
			if lst.Mode()&os.ModeSymlink != 0 {
				tgt, err := os.Stat(p)
				if err != nil {
					continue
				}
				if tgt.IsDir() {
					continue // os.walk lists symlinked dirs but never follows them
				}
				addFile(p)
				continue
			}
			if lst.IsDir() {
				walk(p)
				continue
			}
			addFile(p)
		}
	}

	for _, sp := range sourcePaths {
		if sp == "" {
			continue
		}
		info, err := os.Stat(sp)
		if err != nil {
			continue
		}
		if info.IsDir() {
			walk(sp)
		} else {
			addFile(sp)
		}
	}
	return required
}
