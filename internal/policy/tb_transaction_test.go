package policy

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// T-B ports of the engine-reachable cases in tests/test_transaction_atomicity.py
// (8 of 44; the other 15 mock-internals and 21 bash-orchestration cases stay
// Python-only and are registered in tests/go_port_map.tsv with their reason).
// Assertions are black-box over the same engine entry points the Python test
// uses, with real archives/permissions; no production internals are patched.

func tbWrite(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(path, mode)
}

func tbWriteSHA(t *testing.T, archPath string) {
	t.Helper()
	sum, err := SHA256File(archPath)
	if err != nil {
		t.Fatal(err)
	}
	tbWrite(t, archPath+".sha256", sum+"  "+filepath.Base(archPath)+"\n", 0o600)
}

func tbWriteTarGz(t *testing.T, path string, specs []tarSpec) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, s := range specs {
		hdr := &tar.Header{Name: s.name, Typeflag: s.typ, Mode: s.mode, Linkname: s.link}
		if s.typ == tar.TypeReg {
			hdr.Size = int64(len(s.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if s.typ == tar.TypeReg {
			if _, err := tw.Write([]byte(s.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func tbFindArchive(t *testing.T, bdir string) string {
	t.Helper()
	entries, err := os.ReadDir(bdir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tar.gz") {
			return filepath.Join(bdir, e.Name())
		}
	}
	t.Fatalf("no .tar.gz in %s", bdir)
	return ""
}

func tbArchiveMembers(t *testing.T, arch string) (map[string]*tar.Header, []byte) {
	t.Helper()
	f, err := os.Open(arch)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	members := map[string]*tar.Header{}
	var manifest []byte
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		cp := *hdr
		members[hdr.Name] = &cp
		if hdr.Name == manifestMemberName {
			manifest, err = io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	gz.Close()
	f.Close()
	return members, manifest
}

// tbLegacySnapshot ports _make_v1_full_snapshot: a legacy v1 full-directory
// archive of etc/config + etc/openclash with a managed manifest and .sha256.
func tbLegacySnapshot(t *testing.T, bdir, srcRoot string, managedTargets map[string]any, archName string) string {
	t.Helper()
	arch := filepath.Join(bdir, archName)
	f, err := os.OpenFile(arch, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	seenRel := map[string]bool{}
	var entries []any
	var walk func(absCur, relCur string)
	walk = func(absCur, relCur string) {
		if seenRel[relCur] || isExcludedRuntimePath(relCur) {
			return
		}
		seenRel[relCur] = true
		st, err := os.Lstat(absCur)
		if err != nil {
			return
		}
		switch {
		case st.Mode()&os.ModeSymlink != 0:
			tgt, _ := os.Readlink(absCur)
			hdr := &tar.Header{Name: relCur, Typeflag: tar.TypeSymlink, Linkname: tgt, Mode: 0o777}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			entries = append(entries, map[string]any{"path": relCur, "type": "symlink", "linkname": tgt})
		case st.IsDir():
			mode := st.Mode().Perm()
			if mode == 0 {
				mode = 0o755
			}
			hdr := &tar.Header{Name: relCur, Typeflag: tar.TypeDir, Mode: int64(mode)}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			entries = append(entries, map[string]any{"path": relCur, "type": "dir", "mode": int(mode)})
			children, _ := os.ReadDir(absCur)
			for _, child := range children {
				walk(filepath.Join(absCur, child.Name()), relCur+"/"+child.Name())
			}
		case st.Mode().IsRegular():
			mode := st.Mode().Perm()
			if mode == 0 {
				mode = 0o600
			}
			sum, err := SHA256File(absCur)
			if err != nil {
				t.Fatal(err)
			}
			hdr := &tar.Header{Name: relCur, Typeflag: tar.TypeReg, Mode: int64(mode), Size: st.Size()}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			in, err := os.Open(absCur)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(tw, in); err != nil {
				t.Fatal(err)
			}
			in.Close()
			entries = append(entries, map[string]any{"path": relCur, "type": "file", "mode": int(mode), "size": st.Size(), "sha256": sum})
		}
	}
	for _, relRoot := range []string{"etc/config", "etc/openclash"} {
		abs := filepath.Join(srcRoot, filepath.FromSlash(relRoot))
		if st, err := os.Stat(abs); err == nil && st.IsDir() {
			walk(abs, relRoot)
		}
	}
	manifest := map[string]any{
		"schema_version":  1,
		"format":          "homenet-managed-snapshot-v1",
		"created_at_utc":  "2026-01-01T00:00:01+00:00",
		"entries":         entries,
		"managed_targets": managedTargets,
	}
	mBytes := []byte(pyJSONEncodeSorted(manifest) + "\n")
	hdr := &tar.Header{Name: manifestMemberName, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(mBytes))}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(mBytes); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	tbWriteSHA(t, arch)
	return arch
}

// tbEngineFixture builds the six managed-path layout used by the Python tests.
type tbEngineFixture struct {
	tmp, bdir, rroot, srcRoot, srcOC string
	cfg, land, hr, link, sec, uci    string
}

func tbNewEngineFixture(t *testing.T) *tbEngineFixture {
	t.Helper()
	tmp := t.TempDir()
	f := &tbEngineFixture{
		tmp:     tmp,
		bdir:    filepath.Join(tmp, "backups"),
		rroot:   filepath.Join(tmp, "root"),
		srcRoot: filepath.Join(tmp, "src"),
	}
	f.srcOC = filepath.Join(f.srcRoot, "etc", "openclash")
	for _, d := range []string{
		f.bdir, f.rroot,
		filepath.Join(f.srcRoot, "etc", "config"),
		filepath.Join(f.srcOC, "config"),
		filepath.Join(f.srcOC, "sec_providers"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.cfg = filepath.Join(f.srcOC, "config", "OpenClash-v3.1.2-Final.yaml")
	f.land = filepath.Join(f.srcOC, "sec_providers", "landing_nodes.yaml")
	f.hr = filepath.Join(f.srcOC, "sec_providers", "high_risk_custom.yaml")
	f.link = filepath.Join(f.srcOC, "rule_provider", "high_risk_custom.yaml")
	f.sec = filepath.Join(f.srcOC, "sec_providers", "secrets.yaml")
	f.uci = filepath.Join(f.srcRoot, "etc", "config", "openclash")
	return f
}

func (f *tbEngineFixture) create(t *testing.T, minMiB int) Result {
	t.Helper()
	return cmdCreateSnapshot(f.bdir, f.srcRoot, f.srcOC, minMiB, f.cfg, f.land, f.hr, f.link, f.sec, f.rroot)
}

func (f *tbEngineFixture) restore(t *testing.T, arch string, dry bool) (string, string, int) {
	t.Helper()
	return safeRestoreOutcome(f.bdir, arch, f.rroot, dry, true)
}

// 1) test_safe_restore_rejects_empty_sha_and_legacy_under_require_manifest
func TestTB_SafeRestore_RejectsEmptySHAAndLegacyRequireManifest(t *testing.T) {
	tmp := t.TempDir()
	bdir := filepath.Join(tmp, "backups")
	rroot := filepath.Join(tmp, "root")
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(rroot, "etc", "config", "keep.txt")
	tbWrite(t, keep, "MUST_STAY", 0o644)

	arch := filepath.Join(bdir, "legacy.tar.gz")
	tbWriteTarGz(t, arch, []tarSpec{{name: "etc/config/openclash", typ: tar.TypeReg, body: "legacy", mode: 0o600}})

	// Empty .sha256 must fail cleanly (never panic) with no mutation.
	tbWrite(t, arch+".sha256", "", 0o600)
	if _, stderr, code := safeRestoreOutcome(bdir, arch, rroot, false, true); code != 1 || !strings.Contains(stderr, "SHA256 校验文件为空") {
		t.Fatalf("empty sha = (%d, %q)", code, stderr)
	}
	if body, err := os.ReadFile(keep); err != nil || string(body) != "MUST_STAY" {
		t.Fatalf("keep.txt mutated: %q %v", body, err)
	}
	// Valid sha but no managed manifest under require_manifest must be rejected.
	tbWriteSHA(t, arch)
	if _, stderr, code := safeRestoreOutcome(bdir, arch, rroot, false, true); code != 1 || !strings.Contains(stderr, "LEGACY_SNAPSHOT_NO_MANIFEST") {
		t.Fatalf("legacy require = (%d, %q)", code, stderr)
	}
	if body, err := os.ReadFile(keep); err != nil || string(body) != "MUST_STAY" {
		t.Fatalf("keep.txt mutated by rejected restore: %q %v", body, err)
	}
}

// 2) test_safe_restore_rejects_cache_db_inside_archive_and_corrupt_tar
func TestTB_SafeRestore_RejectsCacheDBAndCorruptTar(t *testing.T) {
	tmp := t.TempDir()
	bdir := filepath.Join(tmp, "backups")
	rroot := filepath.Join(tmp, "root")
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rroot, 0o755); err != nil {
		t.Fatal(err)
	}
	cacheArch := filepath.Join(bdir, "with_cache.tar.gz")
	tbWriteTarGz(t, cacheArch, []tarSpec{{name: "etc/openclash/cache.db", typ: tar.TypeReg, body: "dirty-cache", mode: 0o600}})
	tbWriteSHA(t, cacheArch)
	if _, stderr, code := safeRestoreOutcome(bdir, cacheArch, rroot, true, false); code != 1 || !strings.Contains(stderr, "拒绝包含运行时半成品/缓存的归档条目") {
		t.Fatalf("cache.db = (%d, %q)", code, stderr)
	}

	corrupt := filepath.Join(bdir, "corrupt.tar.gz")
	tbWrite(t, corrupt, "not-a-valid-tar-gz", 0o600)
	tbWriteSHA(t, corrupt)
	// Host-dependent底层异常文本: assert exit code + fail-closed prefix only.
	_, stderr, code := safeRestoreOutcome(bdir, corrupt, rroot, false, true)
	if code != 1 || !(strings.Contains(stderr, "无法打开归档") || strings.Contains(stderr, "读取归档成员失败")) {
		t.Fatalf("corrupt tar = (%d, %q)", code, stderr)
	}
}

// 3) test_staging_binding_detects_missing_tampered_unexpected_and_secrets_drift
func TestTB_StagingBinding_TamperAndSecretsDrift(t *testing.T) {
	tmp := t.TempDir()
	secF := filepath.Join(tmp, "secrets.yaml")
	tplF := filepath.Join(tmp, "tpl.yaml")
	cfgT := filepath.Join(tmp, "live", "config.yaml")
	landT := filepath.Join(tmp, "live", "landing.yaml")
	hrT := filepath.Join(tmp, "live", "high_risk.yaml")
	linkT := filepath.Join(tmp, "live", "rules", "high_risk.yaml")
	stDir := filepath.Join(tmp, ".staging")
	genID := "gen-20260101-000001-100-abcd1234"
	gdir := filepath.Join(stDir, "generations", genID)
	if err := os.MkdirAll(gdir, 0o755); err != nil {
		t.Fatal(err)
	}
	tbWrite(t, secF, "controller_secret: \"SynthSecret123456\"\n", 0o600)
	tbWrite(t, tplF, "mixed-port: 7890\n", 0o600)
	tbWrite(t, filepath.Join(gdir, "config.yaml"), "mixed-port: 7890\n", 0o600)
	tbWrite(t, filepath.Join(gdir, "landing.yaml"), "proxies: []\n", 0o600)

	if res := cmdStagingPublish(stDir, genID, secF, tplF, cfgT, landT, hrT, linkT); res.Code != 0 {
		t.Fatalf("staging-publish = (%d, %q)", res.Code, res.ErrText)
	}
	if res := cmdStagingVerify(stDir, secF, cfgT, landT, hrT, linkT); res.Code != 0 {
		t.Fatalf("staging-verify clean = (%d, %q)", res.Code, res.ErrText)
	}
	extraHR := filepath.Join(gdir, "high_risk.yaml")
	tbWrite(t, extraHR, "payload:\n  - DOMAIN,stale.invalid\n", 0o600)
	if res := cmdStagingVerify(stDir, secF, cfgT, landT, hrT, linkT); res.Code != 1 {
		t.Fatalf("unexpected absent artifact must fail verify: (%d, %q)", res.Code, res.ErrText)
	}
	os.Remove(extraHR)
	if res := cmdStagingVerify(stDir, secF, cfgT, landT, hrT, linkT); res.Code != 0 {
		t.Fatalf("verify after cleanup = (%d, %q)", res.Code, res.ErrText)
	}
	fh, err := os.OpenFile(secF, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fh.WriteString("# modified\n"); err != nil {
		t.Fatal(err)
	}
	fh.Close()
	if res := cmdStagingVerify(stDir, secF, cfgT, landT, hrT, linkT); res.Code != 1 {
		t.Fatalf("secrets drift must fail verify: (%d, %q)", res.Code, res.ErrText)
	}
}

// 4) test_p01_create_snapshot_stdout_contract_single_path_only
func TestTB_CreateSnapshot_StdoutSinglePathOnly(t *testing.T) {
	f := tbNewEngineFixture(t)
	tbWrite(t, f.uci, "config openclash 'config'\n", 0o644)
	tbWrite(t, f.cfg, "mixed-port: 7890\n", 0o600)
	tbWrite(t, f.land, "proxies: []\n", 0o600)

	res := f.create(t, 1)
	if res.Code != 0 {
		t.Fatalf("create-snapshot = (%d, %q %q)", res.Code, res.OutText, res.ErrText)
	}
	lines := []string{}
	for _, ln := range strings.Split(strings.TrimSpace(res.OutText), "\n") {
		if strings.TrimSpace(ln) != "" {
			lines = append(lines, strings.TrimSpace(ln))
		}
	}
	if len(lines) != 1 {
		t.Fatalf("stdout must be exactly one path, got %q", res.OutText)
	}
	snap := lines[0]
	st, err := os.Stat(snap)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("snapshot missing: %v", err)
	}
	base := filepath.Base(snap)
	if !strings.HasPrefix(base, "openclash-backup-") || !strings.HasSuffix(snap, ".tar.gz") {
		t.Fatalf("bad snapshot name %q", base)
	}
	if !pyCommonpathContains(pyRealpath(f.bdir), pyRealpath(snap)) {
		t.Fatalf("snapshot %q outside backup dir %q", snap, f.bdir)
	}
	if strings.Contains(res.OutText, "SPACE_OK") || strings.Contains(res.OutText, "[dry-run]") {
		t.Fatalf("stdout leaked internals: %q", res.OutText)
	}
	if !strings.Contains(res.ErrText, "[dry-run]") {
		t.Fatalf("stderr missing self-check dry-run: %q", res.ErrText)
	}
}

// 5) test_p04_create_snapshot_positive_whitelist_exact_members_and_f10_contract
func TestTB_CreateSnapshot_WhitelistExactMembers(t *testing.T) {
	f := tbNewEngineFixture(t)
	for _, d := range []string{
		filepath.Join(f.srcOC, "sec_providers", ".staging", "generations", "gen-1"),
		filepath.Join(f.srcOC, "rule_provider"),
		filepath.Join(f.srcOC, "core", "meta-backup"),
		filepath.Join(f.srcOC, "history"),
		filepath.Join(f.rroot, "etc", "config"),
		filepath.Join(f.rroot, "etc", "openclash", "config"),
		filepath.Join(f.rroot, "etc", "openclash", "sec_providers"),
		filepath.Join(f.rroot, "etc", "openclash", "rule_provider"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	managedPresent := map[string]string{
		"etc/config/openclash":                             "GEN1_UCI_OPENCLASH\n",
		"etc/openclash/config/OpenClash-v3.1.2-Final.yaml": "GEN1_MAIN_CFG\n",
		"etc/openclash/sec_providers/landing_nodes.yaml":   "GEN1_LANDING\n",
		"etc/openclash/sec_providers/secrets.yaml":         "controller_secret: \"Synth123\"\n",
	}
	excluded := map[string]string{
		"etc/openclash/GeoIP.dat":                                     "STATIC_GEOIP",
		"etc/openclash/GeoSite.dat":                                   "STATIC_GEOSITE",
		"etc/openclash/ASN.mmdb":                                      "STATIC_ASN",
		"etc/openclash/Country.mmdb":                                  "STATIC_COUNTRY",
		"etc/openclash/Model.bin":                                     "STATIC_MODEL",
		"etc/openclash/core/clash_meta":                               "STATIC_CORE",
		"etc/openclash/core/meta-backup/clash_meta":                   "STATIC_CORE_BAK",
		"etc/openclash/history/OpenClash-v3.1.2-Final.db":             "HISTORY_DB",
		"etc/openclash/custom_huge_blob.bin":                          "ARBITRARY_NEW_LARGE_FILE",
		"etc/config/firewall":                                         "UNRELATED_UCI_FIREWALL\n",
		"etc/openclash/user_notes.yaml":                               "USER_SELF_CREATED\n",
		"etc/openclash/cache.db":                                      "RUNTIME_CACHE",
		"etc/openclash/sec_providers/.staging/active-generation.json": "{}\n",
		"etc/openclash/config/stray.tmp.1":                            "TEMP_STRAY",
	}
	for rel, txt := range managedPresent {
		tbWrite(t, filepath.Join(f.srcRoot, filepath.FromSlash(rel)), txt, 0o600)
	}
	for rel, txt := range excluded {
		tbWrite(t, filepath.Join(f.srcRoot, filepath.FromSlash(rel)), txt, 0o600)
	}
	for _, rel := range []string{"etc/config/firewall", "etc/openclash/user_notes.yaml", "etc/openclash/custom_huge_blob.bin"} {
		tbWrite(t, filepath.Join(f.rroot, filepath.FromSlash(rel)), excluded[rel], 0o600)
	}

	if res := f.create(t, 1); res.Code != 0 {
		t.Fatalf("create-snapshot = (%d, %q)", res.Code, res.ErrText)
	}
	arch := tbFindArchive(t, f.bdir)
	members, mBytes := tbArchiveMembers(t, arch)
	expected := map[string]bool{
		manifestMemberName: true,
		"etc/config":       true, "etc/config/openclash": true,
		"etc/openclash": true, "etc/openclash/config": true,
		"etc/openclash/config/OpenClash-v3.1.2-Final.yaml": true,
		"etc/openclash/sec_providers":                      true,
		"etc/openclash/sec_providers/landing_nodes.yaml":   true,
		"etc/openclash/sec_providers/secrets.yaml":         true,
	}
	if len(members) != len(expected) {
		t.Fatalf("archive members = %d %v, want %d", len(members), members, len(expected))
	}
	for name := range expected {
		if _, ok := members[name]; !ok {
			t.Fatalf("missing archive member %q (have %v)", name, members)
		}
	}
	var mf map[string]any
	if err := json.Unmarshal(mBytes, &mf); err != nil {
		t.Fatalf("manifest json: %v", err)
	}
	entryPaths := map[string]bool{}
	for _, e := range mf["entries"].([]any) {
		em := e.(map[string]any)
		entryPaths[em["path"].(string)] = true
	}
	if len(entryPaths) != len(expected)-1 {
		t.Fatalf("manifest entries = %v", entryPaths)
	}
	for name := range expected {
		if name == manifestMemberName {
			continue
		}
		if !entryPaths[name] {
			t.Fatalf("manifest missing entry %q", name)
		}
	}
	targets := mf["managed_targets"].(map[string]any)
	wantTargets := map[string]bool{}
	for rel := range managedPresent {
		wantTargets[rel] = true
	}
	wantTargets["etc/openclash/sec_providers/high_risk_custom.yaml"] = true
	wantTargets["etc/openclash/rule_provider/high_risk_custom.yaml"] = true
	if len(targets) != len(wantTargets) {
		t.Fatalf("managed_targets = %v", targets)
	}
	for rel := range wantTargets {
		if _, ok := targets[rel]; !ok {
			t.Fatalf("managed_targets missing %q", rel)
		}
	}
	for rel, txt := range managedPresent {
		mt := targets[rel].(map[string]any)
		if mt["state"] != "present" || mt["type"] != "file" {
			t.Fatalf("%s state/type = %v", rel, mt)
		}
		wantSHA, err := SHA256File(filepath.Join(f.srcRoot, filepath.FromSlash(rel)))
		if err != nil || mt["sha256"] != wantSHA {
			t.Fatalf("%s sha = %v, want %s (%v)", rel, mt["sha256"], wantSHA, err)
		}
		_ = txt
	}
	for _, rel := range []string{"etc/openclash/sec_providers/high_risk_custom.yaml", "etc/openclash/rule_provider/high_risk_custom.yaml"} {
		mt := targets[rel].(map[string]any)
		if len(mt) != 1 || mt["state"] != "absent" {
			t.Fatalf("%s must be absent-only, got %v", rel, mt)
		}
	}

	// Mutate managed files, add the absent target, edit unrelated files.
	for rel := range managedPresent {
		tbWrite(t, filepath.Join(f.rroot, filepath.FromSlash(rel)), "GEN2_MUTATED_"+filepath.Base(rel)+"\n", 0o600)
	}
	liveHR := filepath.Join(f.rroot, "etc", "openclash", "sec_providers", "high_risk_custom.yaml")
	tbWrite(t, liveHR, "NEWLY_ADDED_HR\n", 0o600)
	postUnrelated := map[string]string{
		"etc/config/firewall":                "POST_SNAPSHOT_FIREWALL_EDIT\n",
		"etc/openclash/user_notes.yaml":      "POST_SNAPSHOT_NOTES_EDIT\n",
		"etc/openclash/custom_huge_blob.bin": "POST_SNAPSHOT_CUSTOM_BLOB\n",
	}
	for rel, txt := range postUnrelated {
		tbWrite(t, filepath.Join(f.rroot, filepath.FromSlash(rel)), txt, 0o600)
	}

	if _, stderr, code := f.restore(t, arch, false); code != 0 {
		t.Fatalf("restore = (%d, %q)", code, stderr)
	}
	for rel, want := range managedPresent {
		body, err := os.ReadFile(filepath.Join(f.rroot, filepath.FromSlash(rel)))
		if err != nil || string(body) != want {
			t.Fatalf("%s restored = %q (%v), want %q", rel, body, err, want)
		}
	}
	if lexists(liveHR) {
		t.Fatalf("absent managed target not revoked: %s", liveHR)
	}
	for rel, want := range postUnrelated {
		body, err := os.ReadFile(filepath.Join(f.rroot, filepath.FromSlash(rel)))
		if err != nil || string(body) != want {
			t.Fatalf("unrelated %s = %q (%v), want %q", rel, body, err, want)
		}
	}

	// Rejection checks: outside whitelist + directory target.
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	tbWrite(t, outside, "x", 0o600)
	if res := cmdCreateSnapshot(f.bdir, f.srcRoot, f.srcOC, 1, outside, f.land, f.hr, f.link, f.sec, f.rroot); res.Code != 1 {
		t.Fatalf("outside target must be rejected: (%d, %q)", res.Code, res.ErrText)
	}
	dirCfg := filepath.Join(f.srcOC, "config", "dir_as_cfg")
	if err := os.MkdirAll(dirCfg, 0o755); err != nil {
		t.Fatal(err)
	}
	if res := cmdCreateSnapshot(f.bdir, f.srcRoot, f.srcOC, 1, dirCfg, f.land, f.hr, f.link, f.sec, f.rroot); res.Code != 1 {
		t.Fatalf("directory target must be rejected: (%d, %q)", res.Code, res.ErrText)
	}

	// Part B (POSIX): managed symlink archived/restored as symlink; escaping rejected.
	if runtime.GOOS == "windows" {
		return
	}
	g := tbNewEngineFixture(t)
	tbWrite(t, g.uci, "UCI\n", 0o644)
	tbWrite(t, g.cfg, "CFG\n", 0o600)
	tbWrite(t, g.land, "LAND\n", 0o600)
	tbWrite(t, g.hr, "HR\n", 0o600)
	tbWrite(t, g.sec, "SEC\n", 0o600)
	if err := os.MkdirAll(filepath.Dir(g.link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../sec_providers/high_risk_custom.yaml", g.link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if res := g.create(t, 1); res.Code != 0 {
		t.Fatalf("symlink snapshot = (%d, %q)", res.Code, res.ErrText)
	}
	symArch := tbFindArchive(t, g.bdir)
	symMembers, _ := tbArchiveMembers(t, symArch)
	hdr, ok := symMembers["etc/openclash/rule_provider/high_risk_custom.yaml"]
	if !ok || hdr.Typeflag != tar.TypeSymlink || hdr.Linkname != "../sec_providers/high_risk_custom.yaml" {
		t.Fatalf("symlink member = %+v ok=%v", hdr, ok)
	}
	if _, stderr, code := g.restore(t, symArch, false); code != 0 {
		t.Fatalf("symlink restore = (%d, %q)", code, stderr)
	}
	liveLink := filepath.Join(g.rroot, "etc", "openclash", "rule_provider", "high_risk_custom.yaml")
	if st, err := os.Lstat(liveLink); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("live link not a symlink: %v", err)
	}
	if tgt, _ := os.Readlink(liveLink); tgt != "../sec_providers/high_risk_custom.yaml" {
		t.Fatalf("live link target = %q", tgt)
	}
	os.Remove(g.link)
	if err := os.Symlink("/etc/shadow", g.link); err != nil {
		t.Fatal(err)
	}
	if res := g.create(t, 1); res.Code != 1 {
		t.Fatalf("escaping symlink must be rejected: (%d, %q)", res.Code, res.ErrText)
	}
}

// 6) test_p04_safe_restore_backward_compatible_with_legacy_v1_full_snapshot
func TestTB_SafeRestore_LegacyV1BackwardCompatible(t *testing.T) {
	tmp := t.TempDir()
	bdir := filepath.Join(tmp, "backups")
	rroot := filepath.Join(tmp, "root")
	srcRoot := filepath.Join(tmp, "src")
	srcOC := filepath.Join(srcRoot, "etc", "openclash")
	for _, d := range []string{
		bdir,
		filepath.Join(srcRoot, "etc", "config"),
		filepath.Join(srcOC, "config"),
		filepath.Join(srcOC, "sec_providers"),
		filepath.Join(rroot, "etc", "config"),
		filepath.Join(rroot, "etc", "openclash", "config"),
		filepath.Join(rroot, "etc", "openclash", "sec_providers"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	legacyFiles := map[string]string{
		"etc/config/openclash":                             "LEGACY_OLD_UCI\n",
		"etc/config/firewall":                              "LEGACY_OLD_FIREWALL\n",
		"etc/openclash/config/OpenClash-v3.1.2-Final.yaml": "LEGACY_OLD_CFG\n",
		"etc/openclash/sec_providers/landing_nodes.yaml":   "LEGACY_OLD_LAND\n",
		"etc/openclash/GeoIP.dat":                          "LEGACY_OLD_GEOIP\n",
		"etc/openclash/custom_legacy.yaml":                 "LEGACY_OLD_CUSTOM\n",
	}
	for rel, txt := range legacyFiles {
		tbWrite(t, filepath.Join(srcRoot, filepath.FromSlash(rel)), txt, 0o600)
		tbWrite(t, filepath.Join(rroot, filepath.FromSlash(rel)), "MUTATED_"+filepath.Base(rel)+"\n", 0o600)
	}
	shaOf := func(rel string) string {
		sum, err := SHA256File(filepath.Join(srcRoot, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	managed := map[string]any{
		"etc/config/openclash":                              map[string]any{"state": "present", "type": "file", "sha256": shaOf("etc/config/openclash")},
		"etc/openclash/config/OpenClash-v3.1.2-Final.yaml":  map[string]any{"state": "present", "type": "file", "sha256": shaOf("etc/openclash/config/OpenClash-v3.1.2-Final.yaml")},
		"etc/openclash/sec_providers/landing_nodes.yaml":    map[string]any{"state": "present", "type": "file", "sha256": shaOf("etc/openclash/sec_providers/landing_nodes.yaml")},
		"etc/openclash/sec_providers/high_risk_custom.yaml": map[string]any{"state": "absent"},
		"etc/openclash/rule_provider/high_risk_custom.yaml": map[string]any{"state": "absent"},
		"etc/openclash/sec_providers/secrets.yaml":          map[string]any{"state": "absent"},
	}
	arch := tbLegacySnapshot(t, bdir, srcRoot, managed, "openclash-backup-20260101-000001-999-legacy01.tar.gz")
	if _, stderr, code := safeRestoreOutcome(bdir, arch, rroot, true, true); code != 0 {
		t.Fatalf("legacy dry-run = (%d, %q)", code, stderr)
	}
	if _, stderr, code := safeRestoreOutcome(bdir, arch, rroot, false, true); code != 0 {
		t.Fatalf("legacy restore = (%d, %q)", code, stderr)
	}
	for rel, want := range legacyFiles {
		body, err := os.ReadFile(filepath.Join(rroot, filepath.FromSlash(rel)))
		if err != nil || string(body) != want {
			t.Fatalf("%s = %q (%v), want %q", rel, body, err, want)
		}
	}
}
