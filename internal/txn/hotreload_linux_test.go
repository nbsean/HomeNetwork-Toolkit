//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// v1.6.0 PR H: a second v4 apply that changes only owned sections is a
// controller hot reload: no OpenClash stop/start (so no dnsmasq restart),
// the same core PID, the running copy rewritten; on failure the previous
// running copy is PUT back; if that fails it is RESTORE_FAILED and still no
// restart is attempted. Restart-class applies on a window-gated router are
// refused without the confirmation.

type ctlRec struct {
	calls []string
	putOK bool // first PUT result
	revOK bool // revert PUT result
	ver   string
	puts  int
	rules int
	subs  string // v2.4.0: /providers/proxies body
}

func (c *ctlRec) call(method, path, data string) string {
	c.calls = append(c.calls, method+" "+path)
	switch {
	case method == "PUT":
		c.puts++
		if (c.puts == 1 && c.putOK) || (c.puts > 1 && c.revOK) {
			return "\n204"
		}
		return "\n500"
	case path == "/version":
		return "{}\n" + c.ver
	case path == "/providers/rules":
		return strings.Repeat(`{"behavior":"domain"}`, c.rules) + "\n200"
	case path == "/providers/proxies" && c.subs != "":
		return c.subs + "\n200"
	}
	return "\n404"
}

// hotBox: first apply (restart class), then a running copy where the core
// "runs", then a second intent that changes only owned sections.
func hotBox(t *testing.T) (*v4box, string, string) {
	t.Helper()
	b := newV4Box(t)
	// stateful uci: get returns what set stored (like real uci after commit)
	st := filepath.Join(b.root, "uci.state")
	writeExec(t, filepath.Join(b.bin, "uci"), "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+b.uciLog+"'\nst='"+st+"'\n"+
		"case \"$1\" in\n  -q) [ \"$2\" = get ] && { v=$(grep -F \"$3=\" \"$st\" 2>/dev/null | tail -n 1); [ -n \"$v\" ] && { echo \"${v#*=}\"; exit 0; }; exit 1; };;\n"+
		"  set) echo \"$2\" >> \"$st\";;\nesac\nexit 0\n")
	writeV4(t, b.etc, v4Doc(true), 1)
	gen := b.sync(t)
	e, s := b.engine(true)
	e.GenerationID = gen
	if code := e.Apply(context.Background()); code != 0 {
		t.Fatalf("first apply: %d\n%s", code, s.text())
	}
	e.Close()
	// the running copy OpenClash would have produced
	run := filepath.Join(b.oc, compiler.ConfigName)
	src, _ := os.ReadFile(b.v4Target())
	os.WriteFile(run, append(src, []byte("secret: run-secret\n")...), 0o600)
	d := v4Doc(true)
	d["custom_rules"] = []any{map[string]any{"type": "DOMAIN-SUFFIX", "value": "hot.example", "target": "DIRECT"}}
	writeV4(t, b.etc, d, 2)
	return b, b.sync(t), run
}

func hotEngine(b *v4box, run string, c *ctlRec) (*Engine, *sink) {
	e, s := b.engine(true)
	e.SettleSample = func(context.Context) (runtime.CoreIdentity, string) {
		return runtime.CoreIdentity{PID: "4242", Ticks: "1", Cfg: run}, ""
	}
	e.Ctl = c.call
	return e, s
}

func initCalls(b *v4box) string { l, _ := os.ReadFile(b.initLog); return string(l) }

func TestHotReloadSuccessNoRestart(t *testing.T) {
	b, gen, run := hotBox(t)
	before := initCalls(b)
	c := &ctlRec{putOK: true, revOK: true, ver: "200"}
	nextRules := 0
	e, s := hotEngine(b, run, c)
	e.GenerationID = gen
	e.Verify = func(context.Context, string, runtime.CoreIdentity) bool { return true }
	// provider count of the overlay text
	nextGen, _ := os.ReadFile(filepath.Join(compiler.StagingDir(b.staging), "generations", gen, compiler.ConfigName))
	nextRules = strings.Count(string(nextGen), "\n    behavior: ")
	c.rules = nextRules
	code := e.Apply(context.Background())
	e.Close()
	if code != ExitOK {
		t.Fatalf("hot apply: %d\n%s", code, s.text())
	}
	if initCalls(b) != before {
		t.Fatalf("hot reload must not run the OpenClash init script:\n%s", initCalls(b))
	}
	got, _ := os.ReadFile(run)
	if !strings.Contains(string(got), "hot.example") || !strings.Contains(string(got), "secret: run-secret\n") {
		t.Fatal("running copy not overlaid (or injected key lost)")
	}
	if a, err := compiler.Applied(compiler.StagingDir(b.staging)); err != nil || a.GenerationID != gen {
		t.Fatalf("generation not committed: %v", err)
	}
	if !strings.Contains(s.text(), "热重载完成") || c.puts != 1 {
		t.Fatalf("calls %v\n%s", c.calls, s.text())
	}
}

// v2.4.0: after a hot reload the LKG copy follows what the core reports: a
// provider with nodes is copied (any format), one with 0 nodes is not.
func TestHotReloadRefreshesLKGFromTheCore(t *testing.T) {
	b, gen, run := hotBox(t)
	pdir := filepath.Join(b.oc, "proxy_provider")
	os.MkdirAll(pdir, 0o700)
	os.WriteFile(filepath.Join(pdir, "sub_a.yaml"), []byte("dHJvamFuOi8vcEAyMDMuMC4xMTMuOTo0NDMjSEsK\n"), 0o600)
	os.WriteFile(filepath.Join(pdir, "sub_b.yaml"), []byte("proxies: []\n"), 0o600)
	c := &ctlRec{putOK: true, revOK: true, ver: "200",
		subs: `{"providers":{"sub_a":{"vehicleType":"HTTP","proxies":[{"name":"x","alive":true}]},"sub_b":{"vehicleType":"HTTP","proxies":[]},"default":{"proxies":[]}}}`}
	e, s := hotEngine(b, run, c)
	e.GenerationID = gen
	e.Verify = func(context.Context, string, runtime.CoreIdentity) bool { return true }
	nextGen, _ := os.ReadFile(filepath.Join(compiler.StagingDir(b.staging), "generations", gen, compiler.ConfigName))
	c.rules = strings.Count(string(nextGen), "\n    behavior: ")
	code := e.Apply(context.Background())
	e.Close()
	if code != ExitOK {
		t.Fatalf("hot apply: %d\n%s", code, s.text())
	}
	lkg := filepath.Join(b.sec, ".lkg")
	if got, _ := os.ReadFile(filepath.Join(lkg, "sub_a.yaml")); !strings.HasPrefix(string(got), "dHJvamFu") {
		t.Fatalf("the cache the core runs on must be backed up\n%s", s.text())
	}
	if _, err := os.Stat(filepath.Join(lkg, "sub_b.yaml")); err == nil {
		t.Fatal("a provider with 0 nodes must not be backed up")
	}
}

func TestHotReloadRevertAndRestoreFailedNeverRestarts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		revOK  bool
		code   int
		reason string
	}{{"reverted", true, ExitRestored, ReasonHotReverted}, {"revert failed", false, ExitRestoreF, ReasonHotRevertFailed}} {
		b, gen, run := hotBox(t)
		before := initCalls(b)
		prev, _ := os.ReadFile(run)
		c := &ctlRec{putOK: false, revOK: tc.revOK, ver: "200"}
		e, s := hotEngine(b, run, c)
		e.GenerationID = gen
		code := e.Apply(context.Background())
		e.Close()
		if code != tc.code || e.RecoveryReason != tc.reason {
			t.Fatalf("%s: code=%d reason=%q\n%s", tc.name, code, e.RecoveryReason, s.text())
		}
		if initCalls(b) != before {
			t.Fatalf("%s: a failed hot reload must never restart OpenClash", tc.name)
		}
		if now, _ := os.ReadFile(run); string(now) != string(prev) {
			t.Fatalf("%s: running copy must stay the previous one", tc.name)
		}
		if _, err := os.Stat(run + ".homenet-new"); err == nil {
			t.Fatalf("%s: temp overlay left behind", tc.name)
		}
	}
}

func TestRestartClassNeedsWindowOnGatedRouter(t *testing.T) {
	b := newV4Box(t)
	writeV4(t, b.etc, v4Doc(true), 1)
	os.WriteFile(filepath.Join(b.etc, "require-window"), []byte("1\n"), 0o600)
	gen := b.sync(t)
	before := initCalls(b)
	e, s := b.engine(true)
	e.GenerationID = gen
	if code := e.Apply(context.Background()); code != ExitErr || e.RecoveryReason != ReasonWindowRequired {
		t.Fatalf("want window refusal: %d %q\n%s", code, e.RecoveryReason, s.text())
	}
	e.Close()
	if initCalls(b) != before {
		t.Fatal("refusal must not touch OpenClash")
	}
	e, s = b.engine(true)
	e.GenerationID, e.WindowConfirmed = gen, true
	if code := e.Apply(context.Background()); code != ExitOK {
		t.Fatalf("confirmed window apply: %d\n%s", code, s.text())
	}
	e.Close()
}
