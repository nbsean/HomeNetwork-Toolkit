//go:build linux

package txn

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// syncBox is an isolated router tree for cmd_sync: live files that sync
// must never touch, a curl stub on PATH (safe-fetch seam) and the repo
// template.
type syncBox struct {
	t                                  *testing.T
	root, oc, sec, rule, cfgDir, bdir  string
	bin, staging, secrets, tpl, argvLg string
	env                                platform.CLIEnv
}

var syncCanaryPAT = "github" + "_pat_" + "SYNCCANARY0123456789abcdefXYZ"

func syncSecrets(gist string) string {
	uuid := strings.Join([]string{"99999999", "1111", "4222", "8333", "444444444444"}, "-")
	return `controller_secret: "SyncStrongSecret123456"
controller_bind: "127.0.0.1:9090"
proxy_bind: "127.0.0.1"
subscriptions:
  primary: "https://primary.example.invalid/sub"
` + gist + `vps_nodes:
  - name: "LAX"
    region: "US"
    server: "us.example.invalid"
    port: "443"
    uuid: "` + uuid + `"
    sni: "www.microsoft.com"
    public_key: "` + strings.Repeat("G", 43) + `"
    short_id: "01234567"
high_risk_domains:
  - "DOMAIN-SUFFIX,risk.example.invalid"
`
}

// curlStub serves rule bodies; a URL containing "fail" exits 22. Its argv
// is logged (stdin is not) so the PAT-in-argv check is meaningful.
const curlStub = `#!/bin/sh
printf '%s\n' "$*" >> "$CURL_ARGV_LOG"
cfg=$(cat)
url=$(printf '%s\n' "$cfg" | sed -n 's/^url = "\(.*\)"$/\1/p')
out=""
while [ $# -gt 0 ]; do [ "$1" = "-o" ] && out="$2"; shift; done
case "$url" in *fail*) exit 22 ;; esac
printf 'payload:\n  - DOMAIN-SUFFIX,remote.example.invalid\n' > "$out"
printf '200\n%s\n' "$url"
`

func newSyncBox(t *testing.T, gist string) *syncBox {
	t.Helper()
	root := t.TempDir()
	b := &syncBox{t: t, root: root, oc: filepath.Join(root, "etc", "openclash"), bdir: filepath.Join(root, "backups"), bin: filepath.Join(root, "bin")}
	b.sec, b.rule, b.cfgDir = filepath.Join(b.oc, "sec_providers"), filepath.Join(b.oc, "rule_provider"), filepath.Join(b.oc, "config")
	b.staging, b.secrets, b.argvLg = filepath.Join(b.sec, ".staging"), filepath.Join(b.sec, "secrets.yaml"), filepath.Join(root, "curl-argv.log")
	b.tpl, _ = filepath.Abs(filepath.Join("..", "..", "openclash", "OpenClash-v3.1.2-Final.example.yaml"))
	for _, d := range []string{b.sec, b.rule, b.cfgDir, b.bdir, b.bin} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(b.secrets, []byte(syncSecrets(gist)), 0o600)
	os.WriteFile(filepath.Join(b.cfgDir, "OpenClash-v3.1.2-Final.yaml"), []byte("# LIVE_CFG\n"), 0o600)
	os.WriteFile(filepath.Join(b.sec, "landing_nodes.yaml"), []byte("# LIVE_LAND\n"), 0o600)
	os.WriteFile(filepath.Join(b.sec, "high_risk_custom.yaml"), []byte("payload:\n  - DOMAIN,live.example.invalid\n"), 0o600)
	os.WriteFile(filepath.Join(b.rule, "x.mrs"), []byte("mrs"), 0o600)
	writeExec(t, filepath.Join(b.bin, "curl"), curlStub)
	t.Setenv("PATH", b.bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CURL_ARGV_LOG", b.argvLg)
	b.env = platform.CLIEnv{
		OpenClashDir: b.oc, SecDir: b.sec, RuleDir: b.rule, ConfigDir: b.cfgDir, BackupDir: b.bdir,
		SecretsFile: b.secrets, LandingFile: filepath.Join(b.sec, "landing_nodes.yaml"),
		HighRiskFile: filepath.Join(b.sec, "high_risk_custom.yaml"), TargetCfg: filepath.Join(b.cfgDir, "OpenClash-v3.1.2-Final.yaml"),
		StagingDir: b.staging, CoreBin: filepath.Join(b.bin, "absent-core"), MainTpl: b.tpl,
	}
	return b
}

func (b *syncBox) engine() (*Engine, *sink) {
	s := &sink{}
	return &Engine{Env: b.env, Run: platform.ExecRunner{},
		Log: s.add("[homenet] "), Warn: s.add("[homenet][WARN] "), Err: s.add("[homenet][ERR] "),
		RawErr: s.add(""), Out: s.add("")}, s
}

// live fingerprints TARGET_CFG, LANDING_FILE, HIGH_RISK_FILE and RULE_DIR.
func (b *syncBox) live() string {
	parts := []string{shaOf(b.t, b.env.TargetCfg), shaOf(b.t, b.env.LandingFile), shaOf(b.t, b.env.HighRiskFile)}
	ents, _ := os.ReadDir(b.rule)
	for _, e := range ents {
		parts = append(parts, e.Name()+"="+shaOf(b.t, filepath.Join(b.rule, e.Name())))
	}
	return strings.Join(parts, ",")
}

func (b *syncBox) gens() []string {
	ents, _ := os.ReadDir(filepath.Join(b.staging, "generations"))
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func (b *syncBox) manifest() map[string]any {
	b.t.Helper()
	gs := b.gens()
	if len(gs) != 1 {
		b.t.Fatalf("want exactly 1 generation, got %v", gs)
	}
	var m map[string]any
	raw, err := os.ReadFile(filepath.Join(b.staging, "generations", gs[0], "manifest.json"))
	if err != nil || json.Unmarshal(raw, &m) != nil {
		b.t.Fatalf("manifest: %v", err)
	}
	return m
}

func artifactSHA(m map[string]any, key string) any {
	return m["artifacts"].(map[string]any)[key].(map[string]any)["sha256"]
}

func TestSyncLocalRulesPublishesWithoutTouchingLive(t *testing.T) {
	b := newSyncBox(t, "")
	live := b.live()
	e, s := b.engine()
	if code := e.Sync(context.Background()); code != 0 {
		t.Fatalf("sync exit %d\n%s", code, s.text())
	}
	e.Close()
	if b.live() != live {
		t.Fatal("sync modified live files")
	}
	ptr, err := os.ReadFile(filepath.Join(b.staging, "active-generation.json"))
	if err != nil || !strings.Contains(string(ptr), b.gens()[0]) {
		t.Fatalf("pointer: %s %v", ptr, err)
	}
	if !regexpGen.MatchString(b.gens()[0]) || !strings.Contains(s.text(), "已原子登记就绪（未修改现网文件）") {
		t.Fatalf("gen id %q\n%s", b.gens()[0], s.text())
	}
	for _, d := range []string{b.staging, filepath.Join(b.staging, "generations"), filepath.Join(b.staging, "generations", b.gens()[0])} {
		if st, _ := os.Stat(d); st.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode %v", d, st.Mode().Perm())
		}
	}
}

func TestSyncDryRunNoLockNoWrites(t *testing.T) {
	b := newSyncBox(t, "")
	holder, err := platform.TryLockFile(filepath.Join(b.bdir, ".homenet.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	before := treeFingerprint(t, b.root)
	e, s := b.engine()
	e.DryRun = true
	if code := e.Sync(context.Background()); code != 0 {
		t.Fatalf("dry-run must not need the tx lock: %d\n%s", code, s.text())
	}
	if after := treeFingerprint(t, b.root); after != before {
		t.Fatalf("dry-run wrote files:\n%s\n---\n%s", before, after)
	}
	if !strings.Contains(s.text(), "[dry-run] 渲染校验通过") {
		t.Fatalf("dry-run output:\n%s", s.text())
	}
}

func treeFingerprint(t *testing.T, root string) string {
	var out []string
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil {
			out = append(out, p+" "+fi.Mode().String()+" "+fi.ModTime().String()+" "+shaOf(t, p))
		}
		return nil
	})
	return strings.Join(out, "\n")
}

func TestSyncWhileApplyHoldsLockExit1(t *testing.T) {
	ab := newBox(t)
	ab.slowFirstStart()
	cmd, out := ab.startGoApply()
	ab.waitInitLog("start")
	sb := newSyncBox(t, "")
	sb.env.BackupDir = ab.bdir
	e, s := sb.engine()
	code := e.Sync(context.Background())
	cmd.Process.Kill()
	cmd.Wait()
	exec.Command("pkill", "-f", "sleep 30").Run()
	if code != 1 || !strings.Contains(s.text(), "已有另一个 homenet 事务正在运行") {
		t.Fatalf("sync during apply: exit %d\n%s\napply:\n%s", code, s.text(), out.String())
	}
	if _, err := os.Stat(sb.staging); !os.IsNotExist(err) {
		t.Fatal("losing sync must not create staging")
	}
}

func TestSyncFetchFailureKeepsExistingRules(t *testing.T) {
	gist := "gist:\n  token: \"" + syncCanaryPAT + "\"\n  rules:\n" +
		"    - name: \"a.yaml\"\n      raw_url: \"https://raw.githubusercontent.com/o/r/main/a.yaml\"\n" +
		"    - name: \"b.yaml\"\n      raw_url: \"https://raw.githubusercontent.com/o/r/main/fail.yaml\"\n"
	b := newSyncBox(t, gist)
	live := b.live()
	e, s := b.engine()
	if code := e.Sync(context.Background()); code != 0 {
		t.Fatalf("sync exit %d\n%s", code, s.text())
	}
	e.Close()
	if !strings.Contains(s.text(), "规则源 #2 (b.yaml) 拉取失败，保留原有规则文件不破坏现网") {
		t.Fatalf("missing fallback warning:\n%s", s.text())
	}
	gen := filepath.Join(b.staging, "generations", b.gens()[0], "high_risk_custom.yaml")
	if shaOf(t, gen) != shaOf(t, b.env.HighRiskFile) {
		t.Fatal("generation high_risk must be a copy of the live file")
	}
	if st, _ := os.Stat(gen); st.Mode().Perm() != 0o600 {
		t.Fatalf("copied high_risk mode %v", st.Mode().Perm())
	}
	if b.live() != live {
		t.Fatal("live files changed")
	}
	argv, _ := os.ReadFile(b.argvLg)
	if len(argv) == 0 || strings.Contains(string(argv), syncCanaryPAT) || strings.Contains(s.text(), syncCanaryPAT) {
		t.Fatalf("PAT leaked (argv %q)", argv)
	}
}

func TestSyncRemoteMergeSuccess(t *testing.T) {
	gist := "gist:\n  token: \"" + syncCanaryPAT + "\"\n  rules:\n" +
		"    - name: \"a.yaml\"\n      raw_url: \"https://raw.githubusercontent.com/o/r/main/a.yaml\"\n"
	b := newSyncBox(t, gist)
	e, s := b.engine()
	if code := e.Sync(context.Background()); code != 0 {
		t.Fatalf("sync exit %d\n%s", code, s.text())
	}
	body, _ := os.ReadFile(filepath.Join(b.staging, "generations", b.gens()[0], "high_risk_custom.yaml"))
	if !strings.Contains(string(body), "remote.example.invalid") || !strings.Contains(string(body), "risk.example.invalid") {
		t.Fatalf("merged rules:\n%s", body)
	}
	left, _ := filepath.Glob(filepath.Join(b.staging, "generations", "*", ".rule_*"))
	if len(left) != 0 || strings.Contains(s.text(), syncCanaryPAT) {
		t.Fatalf("download temps left %v or PAT logged", left)
	}
}

// TestSyncDoesNotPrintGistPlan: bash captures `plan=$(engine gist-plan …)`
// and never prints it, so the plan lines (name<TAB>url) must not reach the
// Out (stdout) stream, in either the real or the dry-run path.
func TestSyncDoesNotPrintGistPlan(t *testing.T) {
	gist := "gist:\n  token: \"" + syncCanaryPAT + "\"\n  rules:\n" +
		"    - name: \"a.yaml\"\n      raw_url: \"https://raw.githubusercontent.com/o/r/main/a.yaml\"\n"
	for _, dry := range []bool{false, true} {
		b := newSyncBox(t, gist)
		s := &sink{}
		var out strings.Builder
		e := &Engine{Env: b.env, Run: platform.ExecRunner{}, DryRun: dry,
			Log: s.add("[homenet] "), Warn: s.add("[homenet][WARN] "), Err: s.add("[homenet][ERR] "),
			RawErr: s.add(""), Out: func(x string) { out.WriteString(x) }}
		if code := e.Sync(context.Background()); code != 0 {
			t.Fatalf("dry=%v sync exit %d\n%s", dry, code, s.text())
		}
		e.Close()
		if strings.Contains(out.String(), "a.yaml\t") || strings.Contains(out.String(), "raw.githubusercontent.com/o/r/main/a.yaml") {
			t.Fatalf("dry=%v: gist plan leaked to stdout: %q", dry, out.String())
		}
	}
}

func TestSyncRenderAndPrecheckFailureDropGeneration(t *testing.T) {
	b := newSyncBox(t, "")
	b.env.MainTpl = filepath.Join(b.root, "missing-template.yaml")
	e, s := b.engine()
	if code := e.Sync(context.Background()); code != 1 || !strings.Contains(s.text(), "渲染配置失败，已丢弃隔离代际") {
		t.Fatalf("render failure: %d\n%s", code, s.text())
	}
	e.Close()
	if g := b.gens(); len(g) != 0 {
		t.Fatalf("render failure left generation %v", g)
	}
	b2 := newSyncBox(t, "")
	writeExec(t, filepath.Join(b2.bin, "core"), "#!/bin/sh\necho precheck-bad\nexit 1\n")
	b2.env.CoreBin = filepath.Join(b2.bin, "core")
	live := b2.live()
	e2, s2 := b2.engine()
	if code := e2.Sync(context.Background()); code != 1 || !strings.Contains(s2.text(), "内核静态预检未通过，已丢弃隔离代际") {
		t.Fatalf("precheck failure: %d\n%s", code, s2.text())
	}
	if g := b2.gens(); len(g) != 0 || b2.live() != live {
		t.Fatalf("precheck failure left generation %v or changed live", g)
	}
	if _, err := os.Stat(filepath.Join(b2.staging, "active-generation.json")); !os.IsNotExist(err) {
		t.Fatal("failed sync must not publish a pointer")
	}
}

// TestSyncParityWithBashPython runs bash `homenet sync` (python engine) and
// Go Sync on identical trees: the published artifacts (config, landing,
// high_risk sha256), the input digests and the pointer shape must match.
//
// PR-G4: bash/python are removed, so the bash side is the frozen golden
// testdata/bash-golden/sync_parity.json (artifact sha256s, input digests,
// pointer key set + schema_version, manifest_rel shape). It is recorded live
// with HOMENET_BASH_GOLDEN_RECORD=1 while bash still exists, then replayed.
func TestSyncParityWithBashPython(t *testing.T) {
	gb := newSyncBox(t, "")
	e, s := gb.engine()
	if code := e.Sync(context.Background()); code != 0 {
		t.Fatalf("go sync %d\n%s", code, s.text())
	}
	got := syncFacts(gb)
	golden := filepath.Join("testdata", "bash-golden", "sync_parity.json")
	raw, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("frozen bash sync golden missing: %v", err)
	}
	var want map[string]string
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(got) {
		t.Errorf("fact set differs: golden %v go %v", want, got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s differs: bash(golden) %q go %q", k, v, got[k])
		}
	}
}

// syncFacts are the cross-engine sync invariants compared above.
func syncFacts(b *syncBox) map[string]string {
	m := b.manifest()
	f := map[string]string{}
	for _, k := range []string{"config", "landing", "high_risk"} {
		f["artifact."+k+".sha256"] = fmt.Sprint(artifactSHA(m, k))
	}
	in := m["inputs"].(map[string]any)
	f["inputs.secrets_sha256"] = fmt.Sprint(in["secrets_sha256"])
	f["inputs.template_sha256"] = fmt.Sprint(in["template_sha256"])
	var p map[string]any
	p1, _ := os.ReadFile(filepath.Join(b.staging, "active-generation.json"))
	json.Unmarshal(p1, &p)
	f["pointer.keys"] = keysOf(p)
	f["pointer.schema_version"] = fmt.Sprint(p["schema_version"])
	f["pointer.manifest_rel_ok"] = fmt.Sprint(p["manifest_rel"] == "generations/"+b.gens()[0]+"/manifest.json")
	return f
}

func keysOf(m map[string]any) string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return strings.Join(ks, ",")
}

var regexpGen = regexp.MustCompile(`^gen-[0-9]{8}-[0-9]{6}-[0-9]+-[0-9a-f]{8}$`)
