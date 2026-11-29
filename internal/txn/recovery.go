package txn

import (
	"context"
	"os"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// beginTx ports `_TX_ACTIVE=1` + the INT/TERM traps (homenet:2554-2558).
// Signal hard rule (docs/known-issues/tx-recovery-signal-race.md): once
// installed, signal.Notify stays installed for the rest of the process —
// signal.Stop / signal.Reset are never called. A first signal while the
// transaction is active cancels the running phase (killing its foreground
// child, like bash `kill $_TX_CHILD_PID`) and the owner goroutine runs the
// single recovery; duplicates are swallowed and never re-enter recovery.
func (e *Engine) beginTx(ctx context.Context) context.Context {
	phaseCtx, cancel := context.WithCancel(ctx)
	e.tx.mu.Lock()
	e.tx.active, e.tx.recovering, e.tx.cancel = true, false, cancel
	e.tx.mu.Unlock()
	if e.RoutedSignals {
		// The CLI owns the single Notify channel and routes every signal
		// through TakeSignal; no second registration is installed.
		return phaseCtx
	}
	ch := e.Signals
	if ch == nil {
		ch = make(chan os.Signal, 8)
		platform.NotifyTxSignals(ch)
	}
	go e.signalLoop(ch)
	return phaseCtx
}

func (e *Engine) signalLoop(ch <-chan os.Signal) {
	for s := range ch {
		e.onSignal(platform.SignalName(s))
	}
}

// TakeSignal is the CLI signal router (RoutedSignals). It atomically decides,
// under the transaction mutex, who owns a SIGINT/SIGTERM: once the
// transaction has begun (active, recovering, committing or final code
// decided) the signal is handled exactly as by beginTx's own loop and true is
// returned; before that it returns false and the caller runs the bash
// `_homenet_on_signal` path (warn + exit 130/143).
func (e *Engine) TakeSignal(name string) bool {
	e.tx.mu.Lock()
	defer e.tx.mu.Unlock()
	if !(e.tx.active || e.tx.recovering || e.tx.committing || e.tx.done) {
		return false
	}
	e.onSignalLocked(name)
	return true
}

func (e *Engine) onSignal(name string) {
	e.tx.mu.Lock()
	defer e.tx.mu.Unlock()
	e.onSignalLocked(name)
}

func (e *Engine) onSignalLocked(name string) {
	switch {
	case e.tx.recovering && !e.tx.done:
		e.Warn("事务恢复正在进行中，忽略重复信号 " + name)
	case e.tx.done || !e.tx.active && !e.tx.committing:
		// final exit code decided (bash `trap '' INT TERM`): swallow.
	case e.tx.committing:
		// commit in progress: never recover; the first signal decides the
		// exit code once the commit tail has completed (commitExit).
		if e.tx.commitSig == "" {
			e.tx.commitSig = name
		}
	case e.tx.signal == "":
		e.tx.signal = name
		if e.tx.cancel != nil {
			e.tx.cancel()
		}
	}
}

// enterCommit atomically either reports a signal already received (→
// recovery) or opens the commit window, so no signal can fall in between.
func (e *Engine) enterCommit() string {
	e.tx.mu.Lock()
	defer e.tx.mu.Unlock()
	if e.tx.signal == "" {
		e.tx.committing = true
	}
	return e.tx.signal
}

func (e *Engine) pendingSignal() string {
	e.tx.mu.Lock()
	defer e.tx.mu.Unlock()
	return e.tx.signal
}

func (e *Engine) failReason() string {
	if s := e.pendingSignal(); s != "" {
		return "signal_" + s
	}
	return "apply_phase_failed"
}

// runRecovery ports _tx_run_recovery (homenet:1766-1793). It runs exactly
// once, on a fresh context so a cancelled phase never aborts the restore.
// Exit 2 = restored (pending/tx-state removed); 3 = restore failed (pending
// and tx-state kept with RECOVERY_FAILED).
func (e *Engine) runRecovery(reason string) int {
	e.tx.mu.Lock()
	if e.tx.recovering {
		e.tx.mu.Unlock()
		return ExitRestoreF
	}
	e.tx.recovering = true
	e.tx.mu.Unlock()

	ctx := context.Background()
	e.writeState("RECOVERING", reason)
	if e.restoreSnapshot(ctx, e.tx.snap) {
		_ = os.Remove(e.backup("pending"))
		_ = os.Remove(e.backup("tx-state.json"))
		e.finish()
		e.Warn("APPLY_FAILED_RESTORED: 上线失败（" + reason + "），已自动恢复快照 " + e.tx.snapBase + " 并核验配置与服务健康（退出码 2）")
		return ExitRestored
	}
	e.writeState("RECOVERY_FAILED", reason)
	e.finish()
	e.Warn("RESTORE_FAILED: 自动回滚或健康核验失败（" + reason + "），pending 与事务记录已保留，请人工介入排查！（退出码 3）")
	return ExitRestoreF
}

// finish marks the final exit code as decided; later signals are swallowed
// silently (the Notify registration itself is kept until process exit).
func (e *Engine) finish() {
	e.tx.mu.Lock()
	e.tx.active, e.tx.done = false, true
	e.tx.mu.Unlock()
}
