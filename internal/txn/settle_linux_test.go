//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// settleBox stubs uci / ubus / curl on PATH and drives the settled-health
// check (v1.5.0 PR A) with a scripted core identity per sample.
type settleBox struct {
	t        *testing.T
	bin, cfg string
	enable   []string // fresh `uci get openclash.config.enable` answers, last repeats
	running  string   // ubus instances.openclash.running
	httpCode string   // controller /version with the right bearer
	bareCode string   // controller /version without the header
	ids      []runtime.CoreIdentity
	calls    int
}

func newSettleBox(t *testing.T) *settleBox {
	t.Helper()
	root := t.TempDir()
	s := &settleBox{t: t, bin: filepath.Join(root, "bin"), cfg: filepath.Join(root, "etc", "openclash", "HomeNet-v4.yaml"),
		enable: []string{"1"}, running: "true", httpCode: "200", bareCode: "401"}
	os.MkdirAll(s.bin, 0o700)
	os.MkdirAll(filepath.Dir(s.cfg), 0o700)
	os.WriteFile(s.cfg, []byte("mixed-port: 7893\nexternal-controller: 0.0.0.0:9090\nsecret: \"SynthCtrlSecret123456\"\n"), 0o600)
	t.Setenv("PATH", s.bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return s
}

func (s *settleBox) write() {
	en := filepath.Join(s.bin, "enable.seq")
	os.WriteFile(en, []byte(strings.Join(s.enable, "\n")+"\n"), 0o600)
	writeExec(s.t, filepath.Join(s.bin, "uci"), `#!/bin/sh
case "$*" in
  *openclash.config.enable*) n=$(cat '`+en+`.n' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '`+en+`.n'
     v=$(sed -n "${n}p" '`+en+`'); [ -z "$v" ] && v=$(tail -n 1 '`+en+`'); echo "$v";;
  *openclash.config.config_path*) echo '`+s.cfg+`';;
  *) exit 1;;
esac
`)
	writeExec(s.t, filepath.Join(s.bin, "ubus"), `#!/bin/sh
echo '{"openclash":{"instances":{"openclash":{"running":`+s.running+`,"pid":4242,"respawn":{"threshold":3600,"timeout":5,"retry":5}}}}}'
`)
	writeExec(s.t, filepath.Join(s.bin, "curl"), `#!/bin/sh
h=$(cat)
case "$h" in *"Authorization: Bearer SynthCtrlSecret123456"*) printf '{"version":"x"}\n%s' '`+s.httpCode+`';; *) printf '\n%s' '`+s.bareCode+`';; esac
`)
}

func (s *settleBox) engine() (*Engine, *sink) {
	s.write()
	k := &sink{}
	e := &Engine{Env: platform.CLIEnv{RestoreRoot: "/", OpenClashDir: filepath.Dir(s.cfg),
		RecoveryHealthAttempts: "2", RecoveryHealthInterval: "0"},
		Run: platform.ExecRunner{}, Log: k.add("[homenet] "), Warn: k.add("[homenet][WARN] "), Err: k.add("[homenet][ERR] "),
		Sleep: func(context.Context, int) {},
		SettleSample: func(context.Context) (runtime.CoreIdentity, string) {
			i := s.calls
			s.calls++
			if len(s.ids) == 0 {
				return runtime.CoreIdentity{}, "runtime_config_path"
			}
			if i >= len(s.ids) {
				i = len(s.ids) - 1
			}
			return s.ids[i], ""
		},
	}
	e.networkProbe = func(context.Context, string, string) bool { return true }
	return e, k
}

func (s *settleBox) id(pid, ticks string) runtime.CoreIdentity {
	return runtime.CoreIdentity{PID: pid, Ticks: ticks, Cfg: s.cfg}
}

func TestSettleHealthyWithBearer(t *testing.T) {
	s := newSettleBox(t)
	s.ids = []runtime.CoreIdentity{s.id("100", "777"), s.id("100", "777")}
	e, k := s.engine()
	if !e.restoredHealthy(context.Background()) || e.RecoveryReason != "" {
		t.Fatalf("healthy core reported unhealthy (%q): %s", e.RecoveryReason, k.text())
	}
}

// Seen on a real router: the core is up long enough for one look, then OpenClash's
// start_fail sets enable=0 and stops it. Must be RECOVERY_FAILED.
func TestSettleOpenClashDisabledAfterStart(t *testing.T) {
	s := newSettleBox(t)
	s.enable = []string{"1", "0"}
	s.ids = []runtime.CoreIdentity{s.id("100", "777"), {}}
	e, k := s.engine()
	if e.restoredHealthy(context.Background()) {
		t.Fatalf("disabled OpenClash reported healthy: %s", k.text())
	}
	if e.RecoveryReason != "proxy_disabled_after_restore" {
		t.Fatalf("reason %q", e.RecoveryReason)
	}
}

func TestSettleCoreUnstable(t *testing.T) {
	s := newSettleBox(t)
	s.ids = []runtime.CoreIdentity{s.id("100", "777"), s.id("101", "900"), s.id("102", "950"), s.id("103", "990")}
	e, _ := s.engine()
	if e.restoredHealthy(context.Background()) || e.RecoveryReason != "core_unstable" {
		t.Fatalf("respawning core accepted (%q)", e.RecoveryReason)
	}
}

func TestSettleNotRunningViaUbus(t *testing.T) {
	s := newSettleBox(t)
	s.running = "false"
	s.ids = []runtime.CoreIdentity{s.id("100", "777")}
	e, _ := s.engine()
	if e.restoredHealthy(context.Background()) || e.RecoveryReason != "proxy_service_not_running" {
		t.Fatalf("ubus running=false accepted (%q)", e.RecoveryReason)
	}
}

func TestSettleNoCore(t *testing.T) {
	s := newSettleBox(t)
	e, _ := s.engine()
	if e.restoredHealthy(context.Background()) || e.RecoveryReason != "core_not_running" {
		t.Fatalf("missing core accepted (%q)", e.RecoveryReason)
	}
}

func TestSettleControllerNeedsBearer(t *testing.T) {
	s := newSettleBox(t)
	s.httpCode = "503"
	s.ids = []runtime.CoreIdentity{s.id("100", "777")}
	e, _ := s.engine()
	if e.restoredHealthy(context.Background()) || e.RecoveryReason != "controller_unreachable" {
		t.Fatalf("controller 503 accepted (%q)", e.RecoveryReason)
	}
	// a secret-less (loopback-only) controller gets no header and the bare 200
	os.WriteFile(s.cfg, []byte("mixed-port: 7893\nexternal-controller: 127.0.0.1:9090\n"), 0o600)
	s.httpCode, s.bareCode, s.calls = "401", "200", 0
	e, k := s.engine()
	if !e.restoredHealthy(context.Background()) {
		t.Fatalf("secret-less controller with bare 200 rejected (%q): %s", e.RecoveryReason, k.text())
	}
}

func TestSettleConfigMismatch(t *testing.T) {
	s := newSettleBox(t)
	other := filepath.Join(filepath.Dir(s.cfg), "Other.yaml")
	os.WriteFile(other, []byte("mixed-port: 7893\n"), 0o600)
	s.ids = []runtime.CoreIdentity{{PID: "100", Ticks: "777", Cfg: other}}
	e, _ := s.engine()
	if e.restoredHealthy(context.Background()) || e.RecoveryReason != "core_config_mismatch" {
		t.Fatalf("core on another config accepted (%q)", e.RecoveryReason)
	}
}

// Rollback reports the reason too and keeps exit 3.
func TestSettleRollbackExit3(t *testing.T) {
	s := newSettleBox(t)
	s.enable = []string{"0"}
	e, _ := s.engine()
	if e.restoredHealthy(context.Background()) {
		t.Fatal("enable=0 accepted")
	}
	if ResultReason(ExitRestoreF, e) != "proxy_disabled_after_restore" || ResultReason(ExitOK, e) != "" {
		t.Fatalf("result reason %q", ResultReason(ExitRestoreF, e))
	}
}

// v1.6.0 rehearsal finding: the pre-adoption configuration may not start
// (here: OpenClash disables itself after the start). AdoptRestore must
// report RESTORE_FAILED with the settled-health reason, never OK.
func TestAdoptRestoreRequiresSettledHealth(t *testing.T) {
	s := newSettleBox(t)
	s.enable = []string{"1", "0"}
	s.ids = []runtime.CoreIdentity{s.id("100", "777"), {}}
	e, k := s.engine()
	bdir := t.TempDir()
	e.Env.BackupDir = bdir
	e.Env.ApplyAllowNonroot = true
	e.EtcDir = t.TempDir()
	e.Env.OpenClashInit = filepath.Join(s.bin, "oc-init")
	writeExec(t, e.Env.OpenClashInit, "#!/bin/sh\nexit 0\n")
	// uci: the settle box answers enable / config_path; import succeeds
	writeExec(t, filepath.Join(s.bin, "uci"), "#!/bin/sh\ncase \"$*\" in\n  *openclash.config.enable*) n=$(cat '"+s.bin+"/n' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '"+s.bin+"/n'; [ $n -le 1 ] && echo 1 || echo 0;;\n  *openclash.config.config_path*) echo '"+s.cfg+"';;\n  import*) cat >/dev/null;;\n  *) exit 1;;\nesac\n")
	dir := filepath.Join(bdir, "adopt-20260101T000000Z")
	os.MkdirAll(dir, 0o700)
	src := filepath.Join(t.TempDir(), "main.yaml")
	files := map[string]string{"uci-openclash.txt": "package openclash\n", "uci-dhcp.txt": "package dhcp\n", "source.yaml": "mode: rule\n", "source.path": src + "\n"}
	man := ""
	for n, b := range files {
		os.WriteFile(filepath.Join(dir, n), []byte(b), 0o600)
		h := sha256.Sum256([]byte(b))
		man += hex.EncodeToString(h[:]) + "  " + n + "\n"
	}
	os.WriteFile(filepath.Join(dir, "MANIFEST.sha256"), []byte(man), 0o600)
	writeMarker(filepath.Join(bdir, "adopt-last"), filepath.Base(dir))
	e.Env.RestoreRoot = "/"
	if code := e.AdoptRestore(context.Background()); code != ExitRestoreF || e.AdoptReason() != "restore_unhealthy" {
		t.Fatalf("code=%d reason=%q\n%s", code, e.AdoptReason(), k.text())
	}
}
