package policy

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// writeTarGz builds a deterministic archive fixture for safe-restore tests.
type tarSpec struct {
	name string
	typ  byte
	body string
	link string
	mode int64
}

func writeTarGz(t *testing.T, path string, specs []tarSpec) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, s := range specs {
		hdr := &tar.Header{Name: s.name, Typeflag: s.typ, Mode: s.mode, Linkname: s.link}
		if s.typ == tar.TypeReg {
			hdr.Size = int64(len(s.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("header %s: %v", s.name, err)
		}
		if s.typ == tar.TypeReg {
			if _, err := tw.Write([]byte(s.body)); err != nil {
				t.Fatalf("body %s: %v", s.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gz close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("file close: %v", err)
	}
}

func writeSHAFile(t *testing.T, archPath string) {
	t.Helper()
	sum, err := SHA256File(archPath)
	if err != nil {
		t.Fatalf("sha: %v", err)
	}
	if err := os.WriteFile(archPath+".sha256", []byte(sum+"  snapshot.tar.gz\n"), 0o600); err != nil {
		t.Fatalf("sha file: %v", err)
	}
}

func manifestJSON(t *testing.T, entries []map[string]any, targets map[string]any) string {
	t.Helper()
	obj := map[string]any{
		"schema_version":  1,
		"format":          "homenet-managed-snapshot-v1",
		"created_at_utc":  "2026-01-01T00:00:00+00:00",
		"entries":         entries,
		"managed_targets": targets,
	}
	raw, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		t.Fatalf("manifest json: %v", err)
	}
	return string(raw) + "\n"
}

func newRestoreFixture(t *testing.T, specs []tarSpec) (backupDir, archPath, restoreRoot string) {
	t.Helper()
	work := t.TempDir()
	backupDir = filepath.Join(work, "backup")
	restoreRoot = filepath.Join(work, "root")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(restoreRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	archPath = filepath.Join(backupDir, "snap.tar.gz")
	writeTarGz(t, archPath, specs)
	writeSHAFile(t, archPath)
	return backupDir, archPath, restoreRoot
}

func TestManifestlessSnapshotRefused(t *testing.T) {
	dir, arch, root := newRestoreFixture(t, []tarSpec{{name: "etc/config/openclash", typ: tar.TypeReg, body: "fixture"}})
	for _, dry := range []bool{true, false} {
		_, msg, code := safeRestoreOutcome(dir, arch, root, dry)
		if code == 0 || !strings.Contains(msg, "LEGACY_SNAPSHOT_NO_MANIFEST") {
			t.Fatalf("dry=%v code=%d msg=%s", dry, code, msg)
		}
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("refusal must leave restore root empty")
	}
}

func withTestManifest(t *testing.T, specs []tarSpec) []tarSpec {
	t.Helper()
	entries := make([]map[string]any, 0, len(specs))
	targets := map[string]any{}
	for _, spec := range specs {
		item := map[string]any{"path": spec.name, "mode": spec.mode}
		switch spec.typ {
		case tar.TypeDir:
			item["type"] = "dir"
		case tar.TypeSymlink:
			item["type"], item["linkname"] = "symlink", spec.link
			targets[spec.name] = map[string]any{"state": "present", "type": "symlink", "linkname": spec.link}
		case tar.TypeReg:
			item["type"] = "file"
			item["size"] = len(spec.body)
			item["sha256"] = fmt.Sprintf("%x", sha256.Sum256([]byte(spec.body)))
			targets[spec.name] = map[string]any{"state": "present", "type": "file", "sha256": item["sha256"]}
		default:
			t.Fatalf("unsupported fixture member type %d", spec.typ)
		}
		entries = append(entries, item)
	}
	return append(specs, tarSpec{name: manifestMemberName, typ: tar.TypeReg, mode: 0o600, body: manifestJSON(t, entries, targets)})
}

func TestSafeRestoreSHAFailures(t *testing.T) {
	backupDir, archPath, root := newRestoreFixture(t, []tarSpec{
		{name: "etc/config/openclash", typ: tar.TypeReg, body: "config\n", mode: 0o600},
	})
	cases := []struct {
		name  string
		setup func()
		want  string
	}{
		{"missing", func() { os.Remove(archPath + ".sha256") }, "缺少 SHA256 校验文件"},
		{"empty", func() { os.WriteFile(archPath+".sha256", []byte("\n"), 0o600) }, "SHA256 校验文件为空"},
		{"format", func() { os.WriteFile(archPath+".sha256", []byte("nothex\n"), 0o600) }, "SHA256 校验文件格式非法"},
		{"mismatch", func() {
			os.WriteFile(archPath+".sha256", []byte(strings.Repeat("a", 64)+"  x\n"), 0o600)
		}, "快照 SHA256 校验失败"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeSHAFile(t, archPath)
			tc.setup()
			_, stderr, code := safeRestoreOutcome(backupDir, archPath, root, true)
			if code != 1 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("got (%d, %q), want 1 + %q", code, stderr, tc.want)
			}
		})
	}
}

func TestSafeRestoreRejectsUnsafeMembers(t *testing.T) {
	cases := []struct {
		name string
		spec tarSpec
		want string
	}{
		{"absolute", tarSpec{name: "/etc/config/x", typ: tar.TypeReg, body: "x", mode: 0o600}, "拒绝绝对路径或非法分隔符条目"},
		{"backslash", tarSpec{name: "etc\\config\\x", typ: tar.TypeReg, body: "x", mode: 0o600}, "拒绝绝对路径或非法分隔符条目"},
		{"traversal", tarSpec{name: "etc/config/../../x", typ: tar.TypeReg, body: "x", mode: 0o600}, "拒绝路径穿越条目"},
		{"outside", tarSpec{name: "root/x", typ: tar.TypeReg, body: "x", mode: 0o600}, "拒绝白名单之外的恢复路径"},
		{"cache", tarSpec{name: "etc/openclash/cache.db", typ: tar.TypeReg, body: "x", mode: 0o600}, "拒绝包含运行时半成品/缓存的归档条目"},
		{"fifo", tarSpec{name: "etc/config/fifo", typ: tar.TypeFifo, mode: 0o600}, "拒绝设备/FIFO 特殊文件"},
		{"symlink-escape", tarSpec{name: "etc/openclash/link", typ: tar.TypeSymlink, link: "../../../etc/shadow"}, "符号链接目标超出恢复白名单"},
		{"hardlink-escape", tarSpec{name: "etc/openclash/hl", typ: tar.TypeLink, link: "../outside"}, "拒绝越界硬链接"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backupDir, archPath, root := newRestoreFixture(t, []tarSpec{tc.spec})
			_, stderr, code := safeRestoreOutcome(backupDir, archPath, root, true)
			if code != 1 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("got (%d, %q), want 1 + %q", code, stderr, tc.want)
			}
		})
	}
}

func TestSafeRestoreDuplicateAndEmpty(t *testing.T) {
	t.Run("duplicate", func(t *testing.T) {
		backupDir, archPath, root := newRestoreFixture(t, []tarSpec{
			{name: "etc/config/openclash", typ: tar.TypeReg, body: "a", mode: 0o600},
			{name: "etc/config/openclash", typ: tar.TypeReg, body: "b", mode: 0o600},
		})
		_, stderr, code := safeRestoreOutcome(backupDir, archPath, root, true)
		if code != 1 || !strings.Contains(stderr, "拒绝重复路径条目") {
			t.Fatalf("got (%d, %q)", code, stderr)
		}
	})
	t.Run("empty", func(t *testing.T) {
		backupDir, archPath, root := newRestoreFixture(t, nil)
		_, stderr, code := safeRestoreOutcome(backupDir, archPath, root, true)
		if code != 1 || !strings.Contains(stderr, "快照归档为空") {
			t.Fatalf("got (%d, %q)", code, stderr)
		}
	})
	t.Run("manifest-only", func(t *testing.T) {
		backupDir, archPath, root := newRestoreFixture(t, []tarSpec{
			{name: manifestMemberName, typ: tar.TypeReg, body: manifestJSON(t, nil, map[string]any{}), mode: 0o600},
		})
		_, stderr, code := safeRestoreOutcome(backupDir, archPath, root, true)
		if code != 1 || !strings.Contains(stderr, "快照归档不包含任何受管载荷条目") {
			t.Fatalf("got (%d, %q)", code, stderr)
		}
	})
	t.Run("duplicate-manifest", func(t *testing.T) {
		mf := manifestJSON(t, nil, map[string]any{})
		backupDir, archPath, root := newRestoreFixture(t, []tarSpec{
			{name: "etc/config/openclash", typ: tar.TypeReg, body: "a", mode: 0o600},
			{name: manifestMemberName, typ: tar.TypeReg, body: mf, mode: 0o600},
			{name: manifestMemberName, typ: tar.TypeReg, body: mf, mode: 0o600},
		})
		_, stderr, code := safeRestoreOutcome(backupDir, archPath, root, true)
		if code != 1 || !strings.Contains(stderr, "归档包含重复的受管清单成员") {
			t.Fatalf("got (%d, %q)", code, stderr)
		}
	})
}

func TestSafeRestoreManifestMismatches(t *testing.T) {
	fileEntry := map[string]any{"path": "etc/config/openclash", "type": "file", "mode": 0o600, "size": 7, "sha256": "deadbeef"}
	targets := map[string]any{"etc/config/openclash": map[string]any{"state": "present", "type": "file", "sha256": "deadbeef"}}
	cases := []struct {
		name    string
		specs   []tarSpec
		entries []map[string]any
		targets map[string]any
		want    string
	}{
		{
			"set-mismatch",
			[]tarSpec{{name: "etc/config/openclash", typ: tar.TypeReg, body: "config\n", mode: 0o600}},
			[]map[string]any{fileEntry, {"path": "etc/openclash/extra", "type": "file", "sha256": "x"}},
			targets,
			"归档成员集合与受管清单不一致",
		},
		{
			"type-mismatch",
			[]tarSpec{{name: "etc/config/openclash", typ: tar.TypeDir, mode: 0o755}},
			[]map[string]any{{"path": "etc/config/openclash", "type": "file", "sha256": "x"}},
			targets,
			"清单文件类型不匹配",
		},
		{
			"unknown-type",
			[]tarSpec{{name: "etc/config/openclash", typ: tar.TypeReg, body: "config\n", mode: 0o600}},
			[]map[string]any{{"path": "etc/config/openclash", "type": "socket"}},
			targets,
			"清单包含未知条目类型",
		},
		{
			"bad-target-state",
			[]tarSpec{{name: "etc/config/openclash", typ: tar.TypeReg, body: "config\n", mode: 0o600}},
			[]map[string]any{fileEntry},
			map[string]any{"etc/config/openclash": map[string]any{"state": "maybe"}},
			"受管目标状态非法",
		},
		{
			"target-outside",
			[]tarSpec{{name: "etc/config/openclash", typ: tar.TypeReg, body: "config\n", mode: 0o600}},
			[]map[string]any{fileEntry},
			map[string]any{"other/path": map[string]any{"state": "absent"}},
			"受管目标路径越界",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mf := manifestJSON(t, tc.entries, tc.targets)
			specs := append([]tarSpec{}, tc.specs...)
			specs = append(specs, tarSpec{name: manifestMemberName, typ: tar.TypeReg, body: mf, mode: 0o600})
			backupDir, archPath, root := newRestoreFixture(t, specs)
			_, stderr, code := safeRestoreOutcome(backupDir, archPath, root, true)
			if code != 1 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("got (%d, %q), want 1 + %q", code, stderr, tc.want)
			}
		})
	}
}

func TestSafeRestoreRealWritesAndNetworkReload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX restore semantics (symlinks/modes) are Linux-only")
	}
	specs := []tarSpec{
		{name: "etc/config", typ: tar.TypeDir, mode: 0o755},
		{name: "etc/config/network", typ: tar.TypeReg, body: "config interface lan\n", mode: 0o600},
		{name: "etc/openclash", typ: tar.TypeDir, mode: 0o755},
		{name: "etc/openclash/landing_nodes.yaml", typ: tar.TypeReg, body: "proxies: []\n", mode: 0o644},
	}
	backupDir, archPath, root := newRestoreFixture(t, withTestManifest(t, specs))
	stdout, stderr, code := safeRestoreOutcome(backupDir, archPath, root, false)
	if code != 0 {
		t.Fatalf("restore failed: %q", stderr)
	}
	if stdout != "NETWORK_RELOAD=1\n" {
		t.Fatalf("stdout = %q", stdout)
	}
	body, err := os.ReadFile(filepath.Join(root, "etc", "config", "network"))
	if err != nil || string(body) != "config interface lan\n" {
		t.Fatalf("restored network = %q, %v", body, err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc", "openclash", "landing_nodes.yaml")); err != nil {
		t.Fatalf("landing not restored: %v", err)
	}
	if strings.Contains(stderr, "NETWORK_RELOAD") {
		t.Fatalf("NETWORK_RELOAD must not leak to stderr: %q", stderr)
	}
}

func TestSafeRestoreRestoresAndRemovesManagedAbsent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX restore semantics are Linux-only")
	}
	work := t.TempDir()
	backupDir := filepath.Join(work, "backup")
	root := filepath.Join(work, "root")
	target := filepath.Join(root, "etc", "openclash")
	if err := os.MkdirAll(filepath.Join(target, "rule_provider"), 0o755); err != nil {
		t.Fatal(err)
	}
	for p, body := range map[string]string{
		"etc/config/openclash":                "uci\n",
		"etc/openclash/config/openclash.yaml": "proxies: []\n",
		"etc/openclash/landing_nodes.yaml":    "proxies: []\n",
		"etc/openclash/secrets.yaml":          "controller_secret: \"x\"\n",
		"etc/openclash/high_risk_custom.yaml": "payload: []\n",
	} {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ruleLink := filepath.Join(target, "rule_provider", "high_risk_custom.yaml")
	created := cmdCreateSnapshot(backupDir, root, target, 0, root, filepath.Join(target, "config", "openclash.yaml"), filepath.Join(target, "landing_nodes.yaml"), filepath.Join(target, "high_risk_custom.yaml"), ruleLink, filepath.Join(target, "secrets.yaml"))
	if created.Code != 0 {
		t.Fatalf("create-snapshot failed: %q", created.ErrText)
	}
	arch := strings.TrimSpace(created.OutText)
	if arch == "" || !strings.HasSuffix(arch, ".tar.gz") {
		t.Fatalf("stdout archive = %q", arch)
	}
	// The rule_provider link was absent at snapshot time -> state=absent.
	// Materialise it now; restore must remove it again.
	if err := os.WriteFile(ruleLink, []byte("later\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Damage a managed file to verify the archive overwrites it.
	if err := os.WriteFile(filepath.Join(target, "landing_nodes.yaml"), []byte("damaged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	restoreRoot := filepath.Join(work, "restore-root")
	if err := os.MkdirAll(restoreRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := safeRestoreOutcome(backupDir, arch, root, false)
	if code != 0 {
		t.Fatalf("real restore failed: %q", stderr)
	}
	if !strings.Contains(stdout, "NETWORK_RELOAD=") {
		t.Fatalf("stdout = %q", stdout)
	}
	if _, err := os.Lstat(ruleLink); !os.IsNotExist(err) {
		t.Fatalf("managed absent target still exists: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(target, "landing_nodes.yaml"))
	if err != nil || string(body) != "proxies: []\n" {
		t.Fatalf("landing after restore = %q, %v", body, err)
	}
}
