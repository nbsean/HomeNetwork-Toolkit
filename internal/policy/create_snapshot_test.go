package policy

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func snapshotRootFixture(t *testing.T) (root, backupDir string) {
	t.Helper()
	work := t.TempDir()
	root = filepath.Join(work, "root")
	backupDir = filepath.Join(work, "backup")
	files := map[string]string{
		"etc/config/openclash":                "config openclash 'config'\n",
		"etc/openclash/config/openclash.yaml": "proxies: []\n",
		"etc/openclash/landing_nodes.yaml":    "proxies: []\n",
		"etc/openclash/secrets.yaml":          "controller_secret: \"x\"\n",
	}
	for rel, body := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "etc", "openclash", "rule_provider"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, backupDir
}

func snapshotArgs(root string) (ocDir, cfg, landing, hr, rule, secrets string) {
	return filepath.Join(root, "etc/openclash"),
		filepath.Join(root, "etc/openclash/config/openclash.yaml"),
		filepath.Join(root, "etc/openclash/landing_nodes.yaml"),
		filepath.Join(root, "etc/openclash/high_risk_custom.yaml"),
		filepath.Join(root, "etc/openclash/rule_provider/high_risk_custom.yaml"),
		filepath.Join(root, "etc/openclash/secrets.yaml")
}

func TestReadOnlySnapshotReview(t *testing.T) {
	root, dir := snapshotRootFixture(t)
	oc := filepath.Join(root, "etc/openclash")
	cfg := filepath.Join(oc, "config/HomeNet-v4.yaml")
	if err := os.WriteFile(cfg, []byte("rules: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r := cmdCreateSnapshot(dir, root, oc, 0, root, cfg)
	if r.Code != 0 {
		t.Fatal(r.ErrText)
	}
	file := strings.TrimSpace(r.OutText)
	if err := os.WriteFile(cfg, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	view := SnapshotReview(dir, file, root)
	if view["settings"] != "same" || view["policy"] != "replace" {
		t.Fatal(view)
	}
	if b, _ := os.ReadFile(cfg); string(b) != "changed" {
		t.Fatal("wrote live configuration")
	}
	if err := os.WriteFile(file+".sha256", []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if SnapshotReview(dir, file, root) != nil {
		t.Fatal("unverified snapshot")
	}
}

func TestCreateSnapshotWritesManifestAndDigest(t *testing.T) {
	root, backupDir := snapshotRootFixture(t)
	ocDir, cfg, landing, hr, rule, secrets := snapshotArgs(root)
	res := cmdCreateSnapshot(backupDir, root, ocDir, 0, root, cfg, landing, hr, rule, secrets)
	if res.Code != 0 {
		t.Fatalf("create-snapshot = (%d, %q)", res.Code, res.ErrText)
	}
	arch := strings.TrimSpace(res.OutText)
	if arch == "" {
		t.Fatalf("empty stdout")
	}
	if filepath.Dir(arch) != backupDir {
		t.Fatalf("archive %q not in backup dir %q", arch, backupDir)
	}
	st, err := os.Stat(arch)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("archive missing: %v", err)
	}
	shaRaw, err := os.ReadFile(arch + ".sha256")
	if err != nil {
		t.Fatalf("sha file: %v", err)
	}
	sum, err := SHA256File(arch)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(shaRaw), sum+"  ") {
		t.Fatalf("sha file %q does not match %q", shaRaw, sum)
	}

	// The manifest must be present, ordered dirs-then-files, and the archive
	// must pass the require-manifest dry-run (its own self-check contract).
	f, err := os.Open(arch)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	var manifestBody string
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, hdr.Name)
		if hdr.Name == manifestMemberName {
			b, rerr := io.ReadAll(tr)
			if rerr != nil {
				gz.Close()
				f.Close()
				t.Fatalf("read manifest: %v", rerr)
			}
			manifestBody = string(b)
		}
	}
	gz.Close()
	f.Close()
	if len(names) == 0 || names[len(names)-1] != manifestMemberName {
		t.Fatalf("manifest must be the last member, got %v", names)
	}
	for _, want := range []string{"etc/config", "etc/openclash", "etc/openclash/config"} {
		found := false
		for _, n := range names {
			if n == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("ancestor dir %q missing from archive %v", want, names)
		}
	}
	if !strings.Contains(manifestBody, `"format": "homenet-managed-snapshot-v1"`) ||
		!strings.Contains(manifestBody, `"schema_version": 1`) ||
		!strings.Contains(manifestBody, `"state": "absent"`) {
		t.Fatalf("manifest body unexpected: %s", manifestBody)
	}
	if _, stderr, code := safeRestoreOutcome(backupDir, arch, root, true); code != 0 {
		t.Fatalf("archive failed its own require-manifest dry-run: %q", stderr)
	}
}

func TestCreateSnapshotRejectsUnsafeTargets(t *testing.T) {
	t.Run("outside-root", func(t *testing.T) {
		root, backupDir := snapshotRootFixture(t)
		outside := filepath.Join(t.TempDir(), "outside.yaml")
		if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		ocDir, _, landing, hr, rule, secrets := snapshotArgs(root)
		res := cmdCreateSnapshot(backupDir, root, ocDir, 0, root, outside, landing, hr, rule, secrets)
		if res.Code != 1 || !strings.Contains(res.ErrText, "受管路径不在快照白名单根目录内") {
			t.Fatalf("got (%d, %q)", res.Code, res.ErrText)
		}
	})
	t.Run("excluded-cache", func(t *testing.T) {
		root, backupDir := snapshotRootFixture(t)
		cache := filepath.Join(root, "etc", "openclash", "cache.db")
		if err := os.WriteFile(cache, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		ocDir, cfg, landing, hr, rule, secrets := snapshotArgs(root)
		res := cmdCreateSnapshot(backupDir, root, ocDir, 0, root, cache, landing, hr, rule, secrets)
		_ = cfg
		if res.Code != 1 || !strings.Contains(res.ErrText, "拒绝包含运行时半成品/缓存作为受管目标") {
			t.Fatalf("got (%d, %q)", res.Code, res.ErrText)
		}
	})
	t.Run("directory-target", func(t *testing.T) {
		root, backupDir := snapshotRootFixture(t)
		ocDir, _, landing, hr, rule, secrets := snapshotArgs(root)
		dirTarget := filepath.Join(root, "etc", "openclash", "config")
		res := cmdCreateSnapshot(backupDir, root, ocDir, 0, root, dirTarget, landing, hr, rule, secrets)
		if res.Code != 1 || !strings.Contains(res.ErrText, "受管目标类型不支持") {
			t.Fatalf("got (%d, %q)", res.Code, res.ErrText)
		}
	})
	t.Run("nothing-to-archive", func(t *testing.T) {
		work := t.TempDir()
		root := filepath.Join(work, "empty-root")
		backupDir := filepath.Join(work, "backup")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		res := cmdCreateSnapshot(backupDir, root, filepath.Join(root, "etc/openclash"), 0, root, "", "", "", "", "")
		if res.Code != 1 || !strings.Contains(res.ErrText, "未找到任何可归档的现存受管目标") {
			t.Fatalf("got (%d, %q)", res.Code, res.ErrText)
		}
	})
}

func TestCreateSnapshotDeduplicatesAndIsUnique(t *testing.T) {
	root, backupDir := snapshotRootFixture(t)
	ocDir, cfg, landing, hr, rule, secrets := snapshotArgs(root)
	first := cmdCreateSnapshot(backupDir, root, ocDir, 0, root, cfg, cfg, hr, rule, secrets)
	if first.Code != 0 {
		t.Fatalf("first = (%d, %q)", first.Code, first.ErrText)
	}
	second := cmdCreateSnapshot(backupDir, root, ocDir, 0, root, cfg, landing, hr, rule, secrets)
	if second.Code != 0 {
		t.Fatalf("second = (%d, %q)", second.Code, second.ErrText)
	}
	if first.OutText == second.OutText {
		t.Fatalf("archive names must be unique: %q", first.OutText)
	}
	for _, out := range []string{first.OutText, second.OutText} {
		arch := strings.TrimSpace(out)
		if _, err := os.Stat(arch); err != nil {
			t.Fatalf("archive %q missing: %v", arch, err)
		}
		if _, err := os.Stat(arch + ".sha256"); err != nil {
			t.Fatalf("digest %q missing: %v", arch, err)
		}
	}
}
