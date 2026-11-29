package platform

import (
	"os"
	"os/signal"
	"syscall"
)

// NotifyTxSignals installs SIGINT/SIGTERM delivery on ch for the transaction
// owner. Per docs/known-issues/tx-recovery-signal-race.md the caller must
// never stop/reset it before the final exit code is decided: repeated signals
// keep landing on ch (and are swallowed) instead of killing the process.
func NotifyTxSignals(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
}

// SignalName returns the bash trap name (INT/TERM) of a tx signal.
func SignalName(s os.Signal) string {
	if s == syscall.SIGTERM {
		return "TERM"
	}
	return "INT"
}

// SendTerm delivers SIGTERM to p (used by the task runner deadline and the
// txn signal tests; syscall stays confined to platform).
func SendTerm(p *os.Process) error { return p.Signal(syscall.SIGTERM) }

// killedBySignal reports the signal number that terminated a child.
func killedBySignal(ps *os.ProcessState) (int, bool) {
	if ps == nil {
		return 0, false
	}
	ws, ok := ps.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() {
		return 0, false
	}
	return int(ws.Signal()), true
}

// EUID is the effective uid (-1 where unsupported).
func EUID() int { return os.Geteuid() }
