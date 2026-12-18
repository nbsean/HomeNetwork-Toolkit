//go:build linux

package txn

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

func TestApplyHappyPathCommits(t *testing.T) {
	b := newBox(t)
	e, s := b.engine(true)
	defer e.Close()
	if code := e.Apply(context.Background()); code != 0 {
		t.Fatalf("apply: %d\n%s", code, s.text())
	}
	if !b.published() || isFile(filepath.Join(b.bdir, "pending")) || !isFile(filepath.Join(b.bdir, "last")) {
		t.Fatalf("commit state wrong:\n%s", s.text())
	}
	for _, want := range []string{"已锁定 25 项受管 openclash.config UCI 策略并完成单次 commit openclash", "APPLIED: 事务上线与真实双路探活全部通过！"} {
		if !strings.Contains(s.text(), want) {
			t.Fatalf("missing %q", want)
		}
	}
}

func shaFile(t *testing.T, p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func TestApplyRollbackPointWarnings(t *testing.T) {
	for _, tc := range []struct{ fault, issue string }{{"last", "snapshot"}, {"tx-state.json", "cleanup"}} {
		t.Run(tc.fault, func(t *testing.T) {
			b := newBox(t)
			live := b.liveSHAs()
			e, s := b.engine(true)
			path := e.backup(tc.fault)
			e.commitHook = func() {
				if e.hasMarker(tc.fault) {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			rc := e.Apply(context.Background())
			e.Close()
			if rc != ExitOK || e.RollbackIssue != tc.issue || !b.published() || strings.Contains(s.text(), "APPLIED:") {
				t.Fatalf("code=%d warning=%q %s", rc, e.RollbackIssue, s.text())
			}
			if markerRef(e.backup("pending")) != e.tx.snapBase || shaFile(t, b.initLog) != "stop\nstart\n" {
				t.Fatal("lost current rollback point or restarted the running service")
			}
			// Even after a storage repair exposes a stale last, the newer
			// pending marker still pins exactly the snapshot we need.
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := writeMarker(e.backup("last"), "stale.tar.gz"); err != nil {
				t.Fatal(err)
			}
			r, log := b.engine(true)
			rc = r.Rollback(context.Background(), "")
			r.Close()
			if rc != ExitOK || r.RollbackIssue != "" || b.liveSHAs() != live || r.hasMarker("pending") || r.hasMarker("tx-state.json") {
				t.Fatalf("failed to recover the latest snapshot: %s", log.text())
			}
			b.publish()
			n, out := b.engine(true)
			defer n.Close()
			if n.Apply(context.Background()) != ExitOK || n.RollbackIssue != "" || markerRef(n.backup("last")) != n.tx.snapBase {
				t.Fatal(out.text())
			}
		})
	}
}

func TestRollbackDamagedPendingBlocksExplicitUntilRepaired(t *testing.T) {
	b := newBox(t)
	e, s := b.engine(true)
	defer e.Close()
	live := b.liveSHAs()
	if e.Apply(context.Background()) != ExitOK {
		t.Fatal(s.text())
	}
	if err := os.Mkdir(e.backup("pending"), 0700); err != nil {
		t.Fatal(err)
	}
	if rc := e.Rollback(context.Background(), ""); rc != ExitRestoreF || !b.published() {
		t.Fatal("implicit rollback ignored a damaged pending marker")
	}
	if rc := e.Rollback(context.Background(), e.tx.snapBase); rc != ExitRestoreF || !b.published() {
		t.Fatalf("manual restore result=%d issue=%q %s", rc, e.RollbackIssue, s.text())
	}
	if !e.hasMarker("pending") {
		t.Fatal("removed an unexpected directory")
	}
	if err := os.Remove(e.backup("pending")); err != nil {
		t.Fatal(err)
	}
	if rc := e.Rollback(context.Background(), e.tx.snapBase); rc != ExitOK || b.liveSHAs() != live {
		t.Fatal(s.text())
	}
}

// Negative 1 + lock ①/③: concurrent apply loses with exit 1, zero state
// change, even with _HOMENET_LOCK_HELD=1 and no flock binary on PATH.
func TestConcurrentApplyLoserExit1ZeroChange(t *testing.T) {
	b := newBox(t)
	t.Setenv("_HOMENET_LOCK_HELD", "1")
	t.Setenv("PATH", b.bin) // no flock binary reachable: native flock(2) only
	holder, _ := b.engine(true)
	if !holder.acquireLock() {
		t.Fatal("holder")
	}
	defer holder.Close()
	before, live := b.stateFiles(), b.liveSHAs()
	e, s := b.engine(true)
	if code := e.Apply(context.Background()); code != ExitErr {
		t.Fatalf("loser: %d", code)
	}
	if !strings.Contains(s.text(), "[homenet][ERR] 已有另一个 homenet 事务正在运行") {
		t.Fatal(s.text())
	}
	if !sameMap(before, b.stateFiles()) || b.liveSHAs() != live {
		t.Fatal("state/live files changed")
	}
}

// Probe failure (internal 11) → external exit 2, live restored.
func TestApplyProbeFailRestoresExit2(t *testing.T) {
	b := newBox(t)
	live := b.liveSHAs()
	e, s := b.engine(false)
	defer e.Close()
	if code := e.Apply(context.Background()); code != ExitRestored {
		t.Fatalf("want 2, got %d\n%s", code, s.text())
	}
	if !strings.Contains(s.text(), "双路探活未通过，触发自动快照回滚！") || !strings.Contains(s.text(), "APPLY_FAILED_RESTORED: 上线失败（apply_phase_failed）") {
		t.Fatal(s.text())
	}
	if b.liveSHAs() != live || isFile(filepath.Join(b.bdir, "pending")) || isFile(filepath.Join(b.bdir, "tx-state.json")) {
		t.Fatal("live not restored or markers left")
	}
}

// Negative 2c: recovery failure → exit 3, pending + tx-state kept.
func TestApplyRecoveryFailExit3KeepsPending(t *testing.T) {
	b := newBox(t)
	b.setInit(`[ "$1" = start ] && exit 1; exit 0`)
	e, s := b.engine(true)
	defer e.Close()
	if code := e.Apply(context.Background()); code != ExitRestoreF {
		t.Fatalf("want 3, got %d\n%s", code, s.text())
	}
	if !strings.Contains(s.text(), "RESTORE_FAILED: 自动回滚或健康核验失败（apply_phase_failed）") {
		t.Fatal(s.text())
	}
	st, _ := os.ReadFile(filepath.Join(b.bdir, "tx-state.json"))
	if !isFile(filepath.Join(b.bdir, "pending")) || !strings.Contains(string(st), `"RECOVERY_FAILED"`) {
		t.Fatalf("pending/tx-state must be kept: %s", st)
	}
}

// Ruling C.4 equivalent of the excluded ruby core-swap case: identity
// (pid/starttime) changes between probe and policy verification → drift
// token → restored, exit 2. Uses a /proc fixture (RUNTIME_PROC_ROOT seam)
// and the real VerifyRuntimePolicy; no production backdoor.
func TestApplyCoreIdentityChangedRestoresExit2(t *testing.T) {
	b := newBox(t)
	proc := t.TempDir()
	mkProc := func(pid, ticks string) {
		d := filepath.Join(proc, pid)
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "cmdline"), []byte("/etc/openclash/core/clash_meta\x00-f\x00"+b.liveCfg+"\x00"), 0o644)
		os.WriteFile(filepath.Join(d, "stat"), []byte(pid+" (clash_meta) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 "+ticks+" 0 0\n"), 0o644)
	}
	mkProc("5555", "112233")
	live := b.liveSHAs()
	e, s := b.engine(true)
	defer e.Close()
	e.Env.RuntimeActiveCfg, e.Env.RuntimeProcRoot = "", proc
	e.Verify = nil // real runtime.VerifyRuntimePolicy
	e.Probe = func(ctx context.Context, cfg string) (runtime.CoreIdentity, bool) {
		id, errTok := runtime.Locate(ctx, e.ProbeEnv(true).Locate, true, "")
		os.RemoveAll(filepath.Join(proc, "5555")) // core replaced after the probe
		mkProc("6666", "998877")
		return id, errTok == ""
	}
	if code := e.Apply(context.Background()); code != ExitRestored {
		t.Fatalf("want 2, got %d\n%s", code, s.text())
	}
	for _, want := range []string{"偏离字段: runtime_core_identity_changed", "运行态策略一致性校验未通过，触发自动快照回滚！", "APPLY_FAILED_RESTORED:"} {
		if !strings.Contains(s.text(), want) {
			t.Fatalf("missing %q\n%s", want, s.text())
		}
	}
	if b.liveSHAs() != live {
		t.Fatal("live config must be restored")
	}
}

// Negative 2a: kill -9 mid-apply → next apply refused (pending) → rollback
// recovers the live files.
func TestKill9MidApplyThenRollback(t *testing.T) {
	b := newBox(t)
	live := b.liveSHAs()
	b.slowFirstStart()
	cmd, out := b.startGoApply()
	b.waitInitLog("start")
	cmd.Process.Kill()
	cmd.Wait()
	if !isFile(filepath.Join(b.bdir, "pending")) {
		t.Fatalf("pending must survive kill -9:\n%s", out.String())
	}
	e, s := b.engine(true)
	if code := e.Apply(context.Background()); code != ExitErr || !strings.Contains(s.text(), "检测到未完成事务标记") {
		t.Fatalf("apply after crash: %d\n%s", code, s.text())
	}
	e.Close()
	r, s2 := b.engine(true)
	defer r.Close()
	if code := r.Rollback(context.Background(), ""); code != 0 {
		t.Fatalf("rollback: %d\n%s", code, s2.text())
	}
	if b.liveSHAs() != live || isFile(filepath.Join(b.bdir, "pending")) {
		t.Fatal("rollback must restore live and clear pending")
	}
}

// Negative 2b: SIGTERM then SIGINT 20 ms later (the PR-G2 race shape),
// repeated; every run must exit 2 with live restored. Iterations via
// TXN_SIGNAL_STRESS (default 5; CI stress uses more).
func TestSignalTermThenIntExit2Stress(t *testing.T) {
	n := 5
	if v, err := strconv.Atoi(os.Getenv("TXN_SIGNAL_STRESS")); err == nil && v > 0 {
		n = v
	}
	fails := 0
	for i := 0; i < n; i++ {
		b := newBox(t)
		live := b.liveSHAs()
		b.slowFirstStart()
		cmd, out := b.startGoApply()
		b.waitInitLog("start")
		platform.SendTerm(cmd.Process)
		time.Sleep(20 * time.Millisecond)
		// Keep firing duplicate SIGINTs through recovery and past the
		// moment the exit code is decided (the PR-G2 race window).
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		var werr error
	burst:
		for {
			cmd.Process.Signal(os.Interrupt)
			select {
			case werr = <-done:
				break burst
			case <-time.After(time.Duration(1+i%3) * time.Millisecond):
			}
		}
		code := exitCode(werr)
		if code != ExitRestored || b.liveSHAs() != live || !strings.Contains(out.String(), "APPLY_FAILED_RESTORED: 上线失败（signal_TERM）") {
			fails++
			t.Errorf("iteration %d: exit %d\n%s", i, code, out.String())
		}
	}
	t.Logf("signal stress: %d/%d iterations exited 2", n-fails, n)
}

// P1-2: a daemonizing `start` (grandchild keeps the inherited stdio open,
// script exits 0) must commit — APPLIED, exit 0, no recovery — and must not
// be stalled by the grandchild.
func TestApplyDaemonizingInitStartCommits(t *testing.T) {
	b := newBox(t)
	pidf := filepath.Join(b.root, "daemon.pid")
	b.setInit(`if [ "$1" = start ]; then echo started; sleep 5 & echo $! > '` + pidf + `'; fi; exit 0`)
	t.Cleanup(func() {
		if pb, err := os.ReadFile(pidf); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(pb))); err == nil {
				if p, err := os.FindProcess(pid); err == nil {
					p.Kill()
				}
			}
		}
	})
	e, s := b.engine(true)
	defer e.Close()
	start := time.Now()
	code := e.Apply(context.Background())
	el := time.Since(start)
	t.Logf("daemonizing init apply: code=%d elapsed=%v", code, el)
	if code != ExitOK || !strings.Contains(s.text(), "APPLIED: 事务上线与真实双路探活全部通过！") {
		t.Fatalf("want APPLIED exit 0, got %d\n%s", code, s.text())
	}
	if el > 2500*time.Millisecond {
		t.Fatalf("apply stalled by daemonized grandchild: %v", el)
	}
	initLog, _ := os.ReadFile(b.initLog)
	if string(initLog) != "stop\nstart\n" || strings.Contains(s.text(), "触发回滚") || strings.Contains(s.text(), "APPLY_FAILED_RESTORED") {
		t.Fatalf("recovery must not run: init log %q\n%s", initLog, s.text())
	}
	if !b.published() || isFile(filepath.Join(b.bdir, "pending")) {
		t.Fatal("live config must be the new generation, pending cleared")
	}
}
