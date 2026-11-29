//go:build linux

package txn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// box is an isolated mock router (mirrors tests/test_transaction_atomicity
// _Sandbox): real files under a temp root, PATH stubs for uci / init.
type box struct {
	t                                  *testing.T
	root, oc, sec, bdir, bin, initLog  string
	liveCfg, liveLand, uciCfg, secrets string
	staging                            string
}

func writeExec(t *testing.T, p, body string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func newBox(t *testing.T) *box {
	t.Helper()
	root := t.TempDir()
	b := &box{t: t, root: root, oc: filepath.Join(root, "etc", "openclash"), bdir: filepath.Join(root, "backups"), bin: filepath.Join(root, "bin")}
	b.sec = filepath.Join(b.oc, "sec_providers")
	b.staging = filepath.Join(b.sec, ".staging")
	b.liveCfg = filepath.Join(b.oc, "config", "OpenClash-v3.1.2-Final.yaml")
	b.liveLand = filepath.Join(b.sec, "landing_nodes.yaml")
	b.uciCfg = filepath.Join(root, "etc", "config", "openclash")
	b.secrets = filepath.Join(b.sec, "secrets.yaml")
	b.initLog = filepath.Join(root, "init.log")
	for _, d := range []string{filepath.Dir(b.uciCfg), filepath.Dir(b.liveCfg), b.sec, filepath.Join(b.oc, "rule_provider"), b.bdir, b.bin} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(b.liveCfg, []byte("mixed-port: 7890\n# OLD_CFG\n"), 0o600)
	os.WriteFile(b.liveLand, []byte("proxies:\n  - name: \"US-Self-Direct-LAX\"\n# OLD_LAND\n"), 0o600)
	os.WriteFile(b.uciCfg, []byte("config openclash 'config'\n\toption enable '1'\n"), 0o600)
	os.WriteFile(b.secrets, []byte("controller_secret: \"SynthCtrlSecret123456\"\n"), 0o600)
	b.setInit("exit 0")
	writeExec(t, filepath.Join(b.bin, "uci"), "#!/bin/sh\n[ \"$1\" = \"-q\" ] && { echo 0; exit 0; }\nexit 0\n")
	t.Setenv("PATH", b.bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	b.publish()
	return b
}

// setInit installs the openclash init stub; body runs after logging "$*".
func (b *box) setInit(body string) {
	writeExec(b.t, filepath.Join(b.bin, "openclash-init"), "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+b.initLog+"'\n"+body+"\n")
}

// publish registers a new staging generation (NEW_CFG / NEW_LAND).
func (b *box) publish() {
	gen := "gen-20260101-000001-100-abcd1234"
	gdir := filepath.Join(b.staging, "generations", gen)
	os.MkdirAll(gdir, 0o700)
	os.WriteFile(filepath.Join(gdir, filepath.Base(b.liveCfg)), []byte("mixed-port: 7890\n# NEW_CFG\n"), 0o600)
	os.WriteFile(filepath.Join(gdir, filepath.Base(b.liveLand)), []byte("proxies:\n  - name: \"US-Self-Direct-LAX\"\n# NEW_LAND\n"), 0o600)
	tpl := filepath.Join(b.root, "tpl.yaml")
	os.WriteFile(tpl, []byte("mixed-port: 7890\n"), 0o600)
	r := policy.StagingPublish(b.staging, gen, b.secrets, tpl, b.liveCfg, b.liveLand,
		filepath.Join(b.sec, "high_risk_custom.yaml"), filepath.Join(b.oc, "rule_provider", "high_risk_custom.yaml"))
	if r.Code != 0 {
		b.t.Fatalf("staging-publish: %s", r.ErrText)
	}
}

func (b *box) env() platform.CLIEnv {
	return platform.CLIEnv{
		OpenClashDir: b.oc, SecDir: b.sec, RuleDir: filepath.Join(b.oc, "rule_provider"), ConfigDir: filepath.Dir(b.liveCfg),
		BackupDir: b.bdir, SecretsFile: b.secrets, LandingFile: b.liveLand, HighRiskFile: filepath.Join(b.sec, "high_risk_custom.yaml"),
		TargetCfg: b.liveCfg, StagingDir: b.staging, CoreBin: filepath.Join(b.bin, "absent-core"), CacheDB: filepath.Join(b.oc, "cache.db"),
		KeepSnapshots: 2, MinFreeMiB: 0, ProbeAttempts: 1, ProbeURL: "http://127.0.0.1:1/generate_204",
		OpenClashInit: filepath.Join(b.bin, "openclash-init"), NetworkInit: filepath.Join(b.bin, "absent-network"),
		RestoreRoot: b.root, SnapshotRoot: b.root, ApplyAllowNonroot: true, ApplySettleSecs: "0",
		ProbeServiceCmd: "true", RuntimeActiveCfg: b.liveCfg, RuntimeProcRoot: "/proc",
	}
}

// engine returns an Engine whose probe/policy phase is a Go seam (no
// production env backdoor): probeOK decides the 11 path.
func (b *box) engine(probeOK bool) (*Engine, *sink) {
	s := &sink{}
	e := &Engine{Env: b.env(), Run: platform.ExecRunner{},
		Log: s.add("[homenet] "), Warn: s.add("[homenet][WARN] "), Err: s.add("[homenet][ERR] "),
		RawErr: s.add(""), Out: s.add(""),
		Sleep: func(context.Context, int) {},
		Probe: func(context.Context, string) (runtime.CoreIdentity, bool) {
			return runtime.CoreIdentity{PID: "mock", Ticks: "mock"}, probeOK
		},
	}
	e.Verify = func(context.Context, string, runtime.CoreIdentity) bool { return true }
	return e, s
}

func shaOf(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		return "missing"
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// liveSHAs is the "现网文件" fingerprint asserted unchanged on rejection.
func (b *box) liveSHAs() [3]string {
	return [3]string{shaOf(b.t, b.liveCfg), shaOf(b.t, b.liveLand), shaOf(b.t, b.uciCfg)}
}

// stateFiles fingerprints every file in BACKUP_DIR (state "零改动").
func (b *box) stateFiles() map[string]string {
	out := map[string]string{}
	ents, _ := os.ReadDir(b.bdir)
	for _, e := range ents {
		out[e.Name()] = shaOf(b.t, filepath.Join(b.bdir, e.Name()))
	}
	return out
}

func sameMap(a, c map[string]string) bool {
	if len(a) != len(c) {
		return false
	}
	for k, v := range a {
		if c[k] != v {
			return false
		}
	}
	return true
}
