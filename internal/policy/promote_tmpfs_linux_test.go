package policy

import (
	"os"
	"strings"
	"testing"
)

// tmpfsMount returns a tmpfs mount point from /proc/mounts ("" if none).
func tmpfsMount() string {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[2] == "tmpfs" && (f[1] == "/dev/shm" || f[1] == "/tmp") {
			if st, err := os.Stat(f[1]); err == nil && st.IsDir() {
				return f[1]
			}
		}
	}
	return ""
}

// The normal promote path still succeeds (no false positive from the new
// checks) and leaves no temp/backup files (Linux: the rule symlink needs
// POSIX symlinks).
func TestStagingPromote_NormalPathAfterStrictChecks(t *testing.T) {
	runNormalPromote(t, newPromoteBox(t))
}

// PR-G4 C2-b (C4-b boundary 2): the stricter D-a..D-e checks must not
// misreport on tmpfs, where fsync and chmod are legal no-op-ish operations.
// A normal publish+promote runs on a real tmpfs directory. CI requires this
// test to PASS (validate-go.yml rejects a SKIP).
func TestStagingPromote_NormalPathOnTmpfs(t *testing.T) {
	mnt := tmpfsMount()
	if mnt == "" {
		t.Skip("no writable tmpfs mount (/dev/shm or /tmp) on this host")
	}
	dir, err := os.MkdirTemp(mnt, "homenet-promote-tmpfs-")
	if err != nil {
		t.Skipf("tmpfs %s not writable: %v", mnt, err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Logf("tmpfs mount %s, fixture %s", mnt, dir)
	runNormalPromote(t, newPromoteBoxIn(t, dir))
}
