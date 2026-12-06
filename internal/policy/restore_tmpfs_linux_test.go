package policy

import (
	"os"
	"path/filepath"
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

// v2.0.0 (successor of the staging-promote tmpfs check): the strict
// snapshot + safe-restore path (fsync, chmod, rename) must not misreport on
// tmpfs, where the routers keep /tmp. CI requires this test to PASS
// (validate-go.yml rejects a SKIP).
func TestSnapshotRestore_RoundTripOnTmpfs(t *testing.T) {
	mnt := tmpfsMount()
	if mnt == "" {
		t.Skip("no writable tmpfs mount (/dev/shm or /tmp) on this host")
	}
	work, err := os.MkdirTemp(mnt, "hn-tmpfs-")
	if err != nil {
		t.Skipf("tmpfs not writable: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(work) })
	root := filepath.Join(work, "root")
	oc := filepath.Join(root, "etc", "openclash")
	cfg := filepath.Join(oc, "config", "HomeNet-v4.yaml")
	uci := filepath.Join(root, "etc", "config", "openclash")
	for p, body := range map[string]string{cfg: "mixed-port: 7890\n# OLD\n", uci: "config openclash 'config'\n"} {
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bdir := filepath.Join(work, "backups")
	res := cmdCreateSnapshot(bdir, root, oc, 0, root, cfg)
	if res.Code != 0 {
		t.Fatalf("create-snapshot on tmpfs = (%d, %q)", res.Code, res.ErrText)
	}
	arch := strings.TrimSpace(res.OutText)
	os.WriteFile(cfg, []byte("mixed-port: 7890\n# NEW\n"), 0o600)
	if _, stderr, code := safeRestoreOutcome(bdir, arch, root, false, true); code != 0 {
		t.Fatalf("safe-restore on tmpfs = (%d, %q)", code, stderr)
	}
	if b, _ := os.ReadFile(cfg); string(b) != "mixed-port: 7890\n# OLD\n" {
		t.Fatalf("restored content = %q", b)
	}
	left, _ := filepath.Glob(filepath.Join(oc, "config", "*.prerestore*"))
	if len(left) != 0 {
		t.Fatalf("restore left temp files: %v", left)
	}
}
