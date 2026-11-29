//go:build linux

package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// PR-G4 C2-c (3/3): Go successors for the Python-side splits of two
// excluded cases (blueprint part 2 C4-a item 4). The policySafeRestore seam
// (internal/txn/faults.go) is replaced through seamSafeRestore, which
// restores it with t.Cleanup; nothing runs in parallel.

func seamSafeRestore(t *testing.T, f func(res policy.Result, dryRun bool) policy.Result) {
	t.Helper()
	real := policySafeRestore
	policySafeRestore = func(bdir, snap, root string, dryRun, requireManifest bool) policy.Result {
		return f(real(bdir, snap, root, dryRun, requireManifest), dryRun)
	}
	t.Cleanup(func() { policySafeRestore = real })
}

func initEvents(t *testing.T, b *box) []string {
	t.Helper()
	raw, _ := os.ReadFile(b.initLog)
	return strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
}

func countIndex(ev []string, want string) (int, int) {
	n, first := 0, -1
	for i, e := range ev {
		if e == want {
			if first < 0 {
				first = i
			}
			n++
		}
	}
	return n, first
}

// test_p04_restore_snapshot_conditional_network_reload_with_mock_init
// (tx:2775) segment (f) :2893-2927: when the real (non dry-run) safe-restore
// stdout is empty, "NETWORK_RELOAD= 0" or broken across lines, restoreSnapshot
// (restore.go:54-61) warns and reloads the network conservatively, once,
// before openclash start; rollback still succeeds. A baseline run with the
// genuine stdout skips the reload (proves the injected stdout decides).
func TestTC_RestoreConservativeNetworkReloadOnMalformedOutput(t *testing.T) {
	b := newBox(t)
	e, _ := b.engine(true)
	if code := e.Apply(context.Background()); code != 0 {
		t.Fatalf("apply: %d", code)
	}
	e.Close()
	last := strings.TrimSpace(shaFile(t, filepath.Join(b.bdir, "last")))
	netInit := filepath.Join(b.bin, "mock-network-init")
	writeExec(t, netInit, "#!/bin/sh\nprintf 'network %s\\n' \"$*\" >> '"+b.initLog+"'\nexit 0\n")
	payload := ""
	inject := false
	seamSafeRestore(t, func(res policy.Result, dryRun bool) policy.Result {
		if inject && !dryRun {
			res.OutText = payload
		}
		return res
	})
	run := func(label string) (string, []string) {
		t.Helper()
		_ = os.WriteFile(b.initLog, nil, 0o600)
		e, s := b.engine(true)
		e.Env.NetworkInit = netInit
		defer e.Close()
		if code := e.Rollback(context.Background(), last); code != 0 {
			t.Fatalf("%s: rollback = %d\n%s", label, code, s.text())
		}
		return s.text(), initEvents(t, b)
	}
	out, ev := run("baseline")
	if n, _ := countIndex(ev, "network reload"); n != 0 || !strings.Contains(out, "跳过 network reload") {
		t.Fatalf("baseline must skip the reload: %v\n%s", ev, out)
	}
	inject = true
	for _, p := range []string{"", "NETWORK_RELOAD= 0\n", "NETWORK_\nRELOAD=0\n"} {
		payload = p
		out, ev := run(strings.TrimSpace(p))
		nr, ir := countIndex(ev, "network reload")
		ns, is := countIndex(ev, "start")
		if nr != 1 || ns != 1 || ir > is {
			t.Fatalf("payload %q: events %v", p, ev)
		}
		if !strings.Contains(out, "未获取到有效 network reload 判据，按保守策略执行 network reload") {
			t.Fatalf("payload %q: conservative warning missing:\n%s", p, out)
		}
	}
}

// test_p1_unreadable_stat_and_post_probe_core_swap_rollback (tx:4094)
// :4095-4097 (T-C: was a grep of the bash source): the core -t precheck
// child gets the low-memory Go runtime knobs GOMEMLIMIT=24MiB, GOGC=10 and
// GOMAXPROCS=1 (preflight.go:109-112), captured by a CORE_BIN stub.
func TestTC_CorePrecheckEnvLowMemoryKnobs(t *testing.T) {
	b := newBox(t)
	for _, k := range []string{"CORE_PRECHECK_GOGC", "CORE_PRECHECK_GOMEMLIMIT", "CORE_PRECHECK_GOMAXPROCS"} {
		t.Setenv(k, "")
	}
	dump := filepath.Join(b.root, "core-env.txt")
	core := filepath.Join(b.bin, "core-stub")
	writeExec(t, core, "#!/bin/sh\nenv > '"+dump+"'\nprintf '%s\\n' \"$*\" >> '"+dump+"'\nexit 0\n")
	e, s := b.engine(true)
	defer e.Close()
	e.Env.CoreBin = core
	if !e.corePrecheck(context.Background(), b.liveCfg, b.liveLand, filepath.Join(b.sec, "high_risk_custom.yaml")) {
		t.Fatalf("precheck failed:\n%s", s.text())
	}
	raw, err := os.ReadFile(dump)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	for _, want := range []string{"GOMEMLIMIT=24MiB", "GOGC=10", "GOMAXPROCS=1", "-d " + b.oc + " -t -f " + b.liveCfg} {
		found := false
		for _, l := range lines {
			found = found || l == want
		}
		if !found {
			t.Fatalf("core precheck child missing %q:\n%s", want, raw)
		}
	}
}
