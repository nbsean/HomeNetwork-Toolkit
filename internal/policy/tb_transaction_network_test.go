package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// 7) test_p04_safe_restore_network_reload_predicate_contract
func TestTB_SafeRestore_NetworkReloadPredicate(t *testing.T) {
	tmp := t.TempDir()
	bdir := filepath.Join(tmp, "backups")
	srcRoot := filepath.Join(tmp, "src")
	rroot := filepath.Join(tmp, "root")
	for _, d := range []string{
		bdir, rroot,
		filepath.Join(srcRoot, "etc", "config"),
		filepath.Join(srcRoot, "etc", "openclash", "config"),
		filepath.Join(srcRoot, "etc", "openclash", "sec_providers"),
		filepath.Join(srcRoot, "etc", "openclash", "rule_provider"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(srcRoot, "etc", "openclash", "config", "main.yaml")
	land := filepath.Join(srcRoot, "etc", "openclash", "sec_providers", "landing.yaml")
	hr := filepath.Join(srcRoot, "etc", "openclash", "sec_providers", "high_risk.yaml")
	sec := filepath.Join(srcRoot, "etc", "openclash", "sec_providers", "secrets.yaml")
	uci := filepath.Join(srcRoot, "etc", "config", "openclash")
	link := filepath.Join(srcRoot, "etc", "openclash", "rule_provider", "high_risk.yaml")
	net := filepath.Join(srcRoot, "etc", "config", "network")
	wifi := filepath.Join(srcRoot, "etc", "config", "wireless")
	tbWrite(t, cfg, "mixed-port: 7890\n", 0o600)
	tbWrite(t, land, "proxies: []\n", 0o600)
	tbWrite(t, hr, "payload: []\n", 0o600)
	tbWrite(t, sec, "controller_secret: \"x\"\n", 0o600)
	tbWrite(t, uci, "config openclash 'config'\n", 0o600)
	if runtime.GOOS != "windows" {
		if err := os.Symlink("../sec_providers/high_risk.yaml", link); err != nil {
			t.Fatal(err)
		}
	}

	// 1) regular snapshot: dry-run stdout empty; real restore NETWORK_RELOAD=0
	res := cmdCreateSnapshot(bdir, srcRoot, filepath.Join(srcRoot, "etc", "openclash"), 1, cfg, land, hr, link, sec, rroot)
	if res.Code != 0 {
		t.Fatalf("std snapshot = (%d, %q)", res.Code, res.ErrText)
	}
	stdArch := strings.TrimSpace(res.OutText)
	if out, _, code := safeRestoreOutcome(bdir, stdArch, rroot, true, true); code != 0 || out != "" {
		t.Fatalf("dry-run = (%d, %q), want empty stdout", code, out)
	}
	out, stderr, code := safeRestoreOutcome(bdir, stdArch, rroot, false, true)
	if code != 0 || strings.TrimSpace(out) != "NETWORK_RELOAD=0" {
		t.Fatalf("std restore = (%d, %q, %q)", code, out, stderr)
	}

	restoreWithLegacy := func(archName string, targets map[string]any) (string, string) {
		t.Helper()
		arch := tbLegacySnapshot(t, bdir, srcRoot, targets, archName)
		o, e, c := safeRestoreOutcome(bdir, arch, rroot, false, true)
		if c != 0 {
			t.Fatalf("%s restore = (%d, %q)", archName, c, e)
		}
		return strings.TrimSpace(o), e
	}

	// 2) legacy snapshot with etc/config/network
	tbWrite(t, net, "config interface 'lan'\n", 0o600)
	netSHA, _ := SHA256File(net)
	if got, _ := restoreWithLegacy("openclash-backup-20260101-000002-102-aa11bb22.tar.gz",
		map[string]any{"etc/config/network": map[string]any{"state": "present", "type": "file", "sha256": netSHA}}); got != "NETWORK_RELOAD=1" {
		t.Fatalf("network archive stdout = %q", got)
	}

	// 3) legacy snapshot with etc/config/wireless
	os.Remove(net)
	tbWrite(t, wifi, "config wifi-device 'radio0'\n", 0o600)
	wifiSHA, _ := SHA256File(wifi)
	if got, _ := restoreWithLegacy("openclash-backup-20260101-000003-103-cc33dd44.tar.gz",
		map[string]any{"etc/config/wireless": map[string]any{"state": "present", "type": "file", "sha256": wifiSHA}}); got != "NETWORK_RELOAD=1" {
		t.Fatalf("wireless archive stdout = %q", got)
	}
	os.Remove(wifi)

	// 4) absent revocation of etc/config/network
	liveNet := filepath.Join(rroot, "etc", "config", "network")
	tbWrite(t, liveNet, "TEMP_NET\n", 0o600)
	if got, _ := restoreWithLegacy("openclash-backup-20260101-000004-104-ee55ff66.tar.gz",
		map[string]any{"etc/config/network": map[string]any{"state": "absent"}}); got != "NETWORK_RELOAD=1" {
		t.Fatalf("absent network stdout = %q", got)
	}
	if lexists(liveNet) {
		t.Fatalf("absent revoked network still exists")
	}

	// 5) corrupted sha256: failure with empty stdout
	tbWrite(t, stdArch+".sha256", strings.Repeat("0", 64)+"  "+filepath.Base(stdArch)+"\n", 0o600)
	if out, _, code := safeRestoreOutcome(bdir, stdArch, rroot, false, true); code != 1 || out != "" {
		t.Fatalf("corrupt sha = (%d, %q), want 1 + empty stdout", code, out)
	}
}

// 8) test_f10_refuse_writing_through_existing_escaping_symlink
func TestTB_SafeRestore_RefuseEscapingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink escaping check")
	}
	tmp := t.TempDir()
	bdir := filepath.Join(tmp, "backups")
	rroot := filepath.Join(tmp, "root")
	outside := filepath.Join(tmp, "outside_target")
	srcOC := filepath.Join(tmp, "src", "etc", "openclash")
	for _, d := range []string{bdir, outside, filepath.Join(rroot, "etc", "openclash"), filepath.Join(srcOC, "sec_providers")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	srcFile := filepath.Join(srcOC, "sec_providers", "landing_nodes.yaml")
	tbWrite(t, srcFile, "proxies: []\n", 0o600)
	res := cmdCreateSnapshot(bdir, filepath.Join(tmp, "src"), srcOC, 1,
		filepath.Join(srcOC, "config", "a.yaml"), srcFile,
		filepath.Join(srcOC, "sec_providers", "high_risk.yaml"),
		filepath.Join(srcOC, "rule_provider", "high_risk.yaml"),
		filepath.Join(srcOC, "sec_providers", "secrets.yaml"), rroot)
	if res.Code != 0 {
		t.Fatalf("create-snapshot = (%d, %q)", res.Code, res.ErrText)
	}
	snap := tbFindArchive(t, bdir)
	if err := os.MkdirAll(filepath.Join(rroot, "etc", "openclash"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(rroot, "etc", "openclash", "sec_providers")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, stderr, code := safeRestoreOutcome(bdir, snap, rroot, false, true); code != 1 {
		t.Fatalf("escaping symlink restore = (%d, %q)", code, stderr)
	}
	if lexists(filepath.Join(outside, "landing_nodes.yaml")) {
		t.Fatalf("write escaped outside restore root")
	}
}
