package policy

import (
	"archive/tar"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// T-B ports of the engine-reachable cases in tests/test_p0_security.py.
// Reclassifications (reported to the Governor before implementation):
//   test_version_detection / test_keypair_parsing_compat_and_exclusion drive
//     bash xray/vps-reality-ops.sh -> T-A (python-only: bash orchestration)
//   test_redirect_handler_blocks_cross_domain_and_strips_auth exercises the
//     Python urllib handler class, which has no Go counterpart (the Go fetcher
//     pins hosts through curl -K and never follows cross-domain redirects)
//     -> T-C (python-only: urllib handler internals)

func TestTB_P0_ValidRestore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink restore")
	}
	tmp := t.TempDir()
	bdir := filepath.Join(tmp, "backups")
	rroot := filepath.Join(tmp, "root")
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rroot, 0o755); err != nil {
		t.Fatal(err)
	}
	arch := filepath.Join(bdir, "openclash-backup-20260101-000000.tar.gz")
	tbWriteTarGz(t, arch, []tarSpec{
		{name: "etc/config/openclash", typ: tar.TypeReg, body: "config openclash\n", mode: 0o600},
		{name: "etc/openclash/sec_providers/high_risk_custom.yaml", typ: tar.TypeReg, body: "payload:\n  - DOMAIN,a.invalid\n", mode: 0o600},
		{name: "etc/openclash/rule_provider/high_risk_custom.yaml", typ: tar.TypeSymlink, link: "../sec_providers/high_risk_custom.yaml", mode: 0o777},
	})
	tbWriteSHA(t, arch)
	if _, stderr, code := safeRestoreOutcome(bdir, arch, rroot, false, false); code != 0 {
		t.Fatalf("valid restore = (%d, %q)", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(rroot, "etc", "config", "openclash")); err != nil {
		t.Fatalf("restored file missing: %v", err)
	}
	link := filepath.Join(rroot, "etc", "openclash", "rule_provider", "high_risk_custom.yaml")
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("restored symlink missing: %v", err)
	}
}

func TestTB_P0_RejectOutsideBackupDir(t *testing.T) {
	tmp := t.TempDir()
	bdir := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(tmp, "outside.tar.gz")
	tbWriteTarGz(t, other, []tarSpec{{name: "etc/config/a", typ: tar.TypeReg, body: "x", mode: 0o600}})
	tbWriteSHA(t, other)
	if _, _, code := safeRestoreOutcome(bdir, other, tmp, false, false); code != 1 {
		t.Fatalf("outside archive must be rejected, got %d", code)
	}
}

func TestTB_P0_RejectBadSHA256(t *testing.T) {
	tmp := t.TempDir()
	bdir := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	arch := filepath.Join(bdir, "snap.tar.gz")
	tbWriteTarGz(t, arch, []tarSpec{{name: "etc/config/a", typ: tar.TypeReg, body: "x", mode: 0o600}})
	tbWrite(t, arch+".sha256", strings.Repeat("0", 64)+"  snap.tar.gz\n", 0o600)
	if _, stderr, code := safeRestoreOutcome(bdir, arch, tmp, false, false); code != 1 || !strings.Contains(stderr, "SHA256 校验失败") {
		t.Fatalf("bad sha = (%d, %q)", code, stderr)
	}
}

func TestTB_P0_RejectTraversalAbsAndBadLinks(t *testing.T) {
	cases := map[string][]tarSpec{
		"absolute":  {{name: "/etc/config/a", typ: tar.TypeReg, body: "x", mode: 0o600}},
		"traversal": {{name: "etc/config/../../pwn", typ: tar.TypeReg, body: "x", mode: 0o600}},
		"nonwhite":  {{name: "etc/passwd", typ: tar.TypeReg, body: "x", mode: 0o600}},
		"symlink":   {{name: "etc/openclash/evil", typ: tar.TypeSymlink, link: "/etc/shadow", mode: 0o777}},
		"hardlink":  {{name: "etc/openclash/evil", typ: tar.TypeLink, link: "etc/shadow"}},
	}
	for name, specs := range cases {
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			bdir := filepath.Join(tmp, "backups")
			if err := os.MkdirAll(bdir, 0o755); err != nil {
				t.Fatal(err)
			}
			arch := filepath.Join(bdir, "bad.tar.gz")
			tbWriteTarGz(t, arch, specs)
			tbWriteSHA(t, arch)
			if _, _, code := safeRestoreOutcome(bdir, arch, tmp, false, false); code != 1 {
				t.Fatalf("%s must be rejected, got %d", name, code)
			}
		})
	}
}
