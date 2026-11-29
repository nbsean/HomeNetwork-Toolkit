package policy

import (
	"archive/tar"
	"encoding/json"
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

func TestTB_P0_AllowedGitHubURLs(t *testing.T) {
	for _, url := range []string{
		"https://gist.githubusercontent.com/user/id/raw/high_risk_custom.yaml",
		"https://raw.githubusercontent.com/owner/repo/main/high_risk_custom.yaml",
		"https://api.github.com/repos/owner/repo/contents/high_risk_custom.yaml",
		"https://raw.githubusercontent.com:443/owner/repo/main/rule.yaml",
	} {
		if ok, msg := ValidateGitHubURL(url); !ok {
			t.Fatalf("expected valid URL %q, got: %s", url, msg)
		}
	}
}

func TestTB_P0_RejectedURLs(t *testing.T) {
	for _, url := range []string{
		"http://raw.githubusercontent.com/owner/repo/main/a.yaml",
		"https://evil.example.invalid/owner/repo/main/a.yaml",
		"https://user:pass@raw.githubusercontent.com/owner/repo/main/a.yaml",
		"https://raw.githubusercontent.com:8443/owner/repo/main/a.yaml",
		"https://raw.githubusercontent.com/owner/repo/main/a.yaml\r\nX-Injected: 1",
		"https://raw.githubusercontent.com/",
	} {
		if ok, _ := ValidateGitHubURL(url); ok {
			t.Fatalf("expected rejected URL: %q", url)
		}
	}
}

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

func TestTB_P0_BindAddrValidation(t *testing.T) {
	cases := []struct {
		addr      string
		allowPort bool
		want      bool
	}{
		{"127.0.0.1:9090", true, true},
		{"192.168.1.1:9090", true, true},
		{"0.0.0.0:9090", true, false},
		{"*:9090", true, false},
		{"8.8.8.8:9090", true, false},
		{"127.0.0.1", false, true},
		{"*", false, false},
	}
	for _, tc := range cases {
		if got, msg := ValidateBindAddr(tc.addr, tc.allowPort); got != tc.want {
			t.Fatalf("ValidateBindAddr(%q, %v) = %v (%s), want %v", tc.addr, tc.allowPort, got, msg, tc.want)
		}
	}
}

func TestTB_P0_InspectPortsDynamic(t *testing.T) {
	tmp := t.TempDir()
	cfg := filepath.Join(tmp, "oc.yaml")
	tbWrite(t, cfg, "mixed-port: 17890\n"+
		"bind-address: \"192.168.8.1\"\n"+
		"external-controller: \"127.0.0.1:19090\"\n"+
		"secret: \"DummyStrongSecret123456\"\n"+
		"dns:\n"+
		"  listen: 127.0.0.1:17874\n", 0o600)
	res := cmdInspectPorts(cfg)
	if res.Code != 0 {
		t.Fatalf("inspect-ports = (%d, %q)", res.Code, res.ErrText)
	}
	var info struct {
		ExternalController string `json:"external_controller"`
		BindAddress        string `json:"bind_address"`
		MixedPort          int    `json:"mixed_port"`
		DNSListen          string `json:"dns_listen"`
		SecretSet          bool   `json:"secret_set"`
		Ports              []int  `json:"ports"`
	}
	if err := json.Unmarshal([]byte(res.OutText), &info); err != nil {
		t.Fatalf("inspect-ports json: %v (%q)", err, res.OutText)
	}
	if info.ExternalController != "127.0.0.1:19090" || info.BindAddress != "192.168.8.1" ||
		info.DNSListen != "127.0.0.1:17874" || !info.SecretSet {
		t.Fatalf("inspect-ports fields = %+v", info)
	}
	want := []int{17874, 17890, 19090}
	if len(info.Ports) != len(want) {
		t.Fatalf("ports = %v, want %v", info.Ports, want)
	}
	for i := range want {
		if info.Ports[i] != want[i] {
			t.Fatalf("ports = %v, want %v", info.Ports, want)
		}
	}
}
