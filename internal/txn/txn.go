// Package txn is the native transaction engine (PR-G3): the engine tx lock,
// snapshot creation/pruning, pending/last/tx-state markers, the apply state
// machine, recovery with health re-check, and rollback. It never writes to
// process streams itself: every line goes through the Log/Warn/Err/Stderr
// callbacks injected by surface.
package txn

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// Exit codes visible to the caller (blueprint §2.1.2). The probe sub-phase
// codes 11/12 stay internal and always map to 2/3 (design decision C.1).
const (
	ExitOK       = 0
	ExitErr      = 1
	ExitRestored = 2
	ExitRestoreF = 3
	ExitSIGINT   = 130 // signal received during commit, commit completed
	ExitSIGTERM  = 143

	probeFailed  = 11
	policyFailed = 12
)

// Engine runs one CLI transaction command.
type Engine struct {
	Env    platform.CLIEnv
	Run    platform.Runner
	Lock   platform.Lock
	DryRun bool

	Log, Warn, Err func(string) // [homenet] / [homenet][WARN] / [homenet][ERR]
	RawErr         func(string) // raw child stderr passthrough (engine messages)
	Out            func(string) // raw child stdout passthrough

	// Seams for tests; nil uses the production implementation.
	Probe        func(ctx context.Context, cfg string) (runtime.CoreIdentity, bool)
	Verify       func(ctx context.Context, rendered string, exp runtime.CoreIdentity) bool
	Sleep        func(ctx context.Context, seconds int)
	CorePrecheck func(ctx context.Context, cfg string) bool
	Signals      chan os.Signal
	// RoutedSignals: the caller (native CLI) installed the only Notify and
	// forwards every signal to TakeSignal; beginTx registers nothing.
	RoutedSignals bool
	Look          func(name string) string // PATH lookup for probe tools
	// SettleSample replaces the /proc core identity sample of the settled-
	// health check (tests only; nil = runtime.Locate).
	SettleSample func(ctx context.Context) (runtime.CoreIdentity, string)
	// RecoveryReason is the settled-health reason of a failed recovery or
	// rollback ("" when healthy), reported as the task result reason.
	RecoveryReason string

	// v4 (T-C V2-2): EtcDir overrides $HOMENET_ETC (tests); GenerationID is
	// the generation apply must bind; GenerationOut
	// and Stale report the bound generation and an E_STALE refusal.
	EtcDir        string
	GenerationID  string
	GenerationOut string

	// Ctl (v1.6.0 PR H) replaces the controller HTTP call in tests; it
	// returns "<body>\n<status>" like the curl invocation.
	Ctl              func(method, path, data string) string
	NetworkState     string
	NetworkIssue     string
	SourceIssue      string
	PersistenceIssue string // current core accepted the change, commit tail incomplete
	RollbackIssue    string // rollback point or transaction marker cleanup incomplete
	networkProbe     func(context.Context, string, string) bool

	// WindowConfirmed (v1.6.0 PR H): the operator confirmed a maintenance
	// window for a restart-class apply on a router that requires one.
	WindowConfirmed bool

	// v1.6.0 PR D: adoption state (adopting: the apply writes the D5 switches).
	adopting    bool
	adoptRef    string
	adoptInput  *compiler.AdoptInput
	adoptSeeds  map[string]string
	adoptReason string
	Stale       bool
	// WarnCodes (B4, Contract v2) are the warn finding codes of the
	// compiled (sync) or bound (apply) v4 generation, e.g. relay_spof.
	WarnCodes []string
	// Attribution (B4) is the structured B2 attribution of a failed v4
	// apply: egress_chain, providers, restored_snapshot (names only).
	Attribution map[string]any

	v4      *v4State
	release func()
	// commitHook runs right after the commit window opens (test seam only;
	// nil in production, never read from the environment).
	commitHook func()
	subNodes   map[string]int // v2.4.0: sub_* node counts of the passing probe (LKG copy)
	oldSubs    subSources
	newSubs    subSources
	tx         txState
	temps      tempRegistry // private temp dirs, removed by CleanupTemps
}

// txState is the process-internal transaction state. It is never read from
// the environment (_HOMENET_LOCK_HELD and friends have no effect).
type txState struct {
	mu         sync.Mutex
	lockHeld   bool
	active     bool
	recovering bool
	committing bool
	commitSig  string // first INT/TERM received while committing
	done       bool
	signal     string
	cancel     context.CancelFunc
	snap       string
	snapBase   string
	genID      string
}

// Keep the common path and error handling in one place on small routers.
//
//go:noinline
func (e *Engine) backup(name string) string { return filepath.Join(e.Env.BackupDir, name) }

//go:noinline
func (e *Engine) fail(msg string) int {
	e.Err(msg)
	return ExitErr
}

func (e *Engine) stderrRaw(s string) {
	if s != "" && e.RawErr != nil {
		e.RawErr(s)
	}
}

// Close releases the engine lock (process exit would do the same).
func (e *Engine) Close() {
	if e.release != nil {
		e.release()
		e.release = nil
	}
}

// acquireLock ports acquire_tx_lock: flock(LOCK_EX|LOCK_NB) on
// $BACKUP_DIR/.homenet.lock via flock(2) (interoperable with bash `flock -n
// 9`), no PID written, no external flock binary consulted. ok=false means
// the error line was already printed (exit 1).
func (e *Engine) acquireLock() bool {
	e.tx.mu.Lock()
	held := e.tx.lockHeld
	e.tx.mu.Unlock()
	if held {
		return true
	}
	if err := os.MkdirAll(e.Env.BackupDir, 0o700); err != nil {
		e.Err("无法创建备份目录: " + e.Env.BackupDir)
		return false
	}
	if err := os.Chmod(e.Env.BackupDir, 0o700); err != nil {
		e.Err("无法设置备份目录权限: " + e.Env.BackupDir)
		return false
	}
	lockFile := e.backup(".homenet.lock")
	locker := e.Lock
	if locker == nil {
		locker = platform.FlockLocker{}
	}
	rel, err := locker.TryLock(lockFile)
	if errors.Is(err, platform.ErrLocked) {
		e.Err("已有另一个 homenet 事务正在运行（锁文件: " + lockFile + "）")
		return false
	}
	if err != nil {
		e.Err("无法获取统一事务锁，已拒绝执行变更（锁文件: " + lockFile + "）")
		return false
	}
	if platform.Upgrading() {
		rel()
		e.Err("系统升级中，请稍后重试")
		return false
	}
	e.release = rel
	e.tx.mu.Lock()
	e.tx.lockHeld = true
	e.tx.mu.Unlock()
	return true
}

// AcquireLock is acquire_tx_lock for non-transaction writers (init,
// pull-vps): same lock, same messages; released by Close or process exit.
func (e *Engine) AcquireLock() bool { return e.acquireLock() }

// writeMarker ports _tx_write_marker_file (single line, 0600, atomic).
func writeMarker(path, value string) error {
	return platform.WriteFileAtomic(path, []byte(value+"\n"), 0o600)
}

// writeState ports _tx_write_state via policy.TxWriteState (errors ignored
// exactly like the bash `|| true`).
func (e *Engine) writeState(phase, note string) {
	if e.tx.snapBase == "" {
		return
	}
	gen := e.tx.genID
	if gen == "" {
		gen = "unknown"
	}
	_ = policy.TxWriteState(e.backup("tx-state.json"), e.tx.snapBase, gen, phase, note)
}

func (e *Engine) sleep(ctx context.Context, sec int) {
	if e.Sleep != nil {
		e.Sleep(ctx, sec)
		return
	}
	t := time.NewTimer(time.Duration(sec) * time.Second)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// A malformed marker is not an absent one. Never fall through to an older
// rollback point when its higher-priority reference cannot be opened.
func (e *Engine) hasMarker(name string) bool {
	_, err := os.Lstat(e.backup(name))
	return !os.IsNotExist(err)
}

// markerRef reads a marker like `tr -d ' \t\r\n' < file`.
func markerRef(path string) string {
	b, err := platform.ReadRegularFile(path, 4096)
	if err != nil {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, string(b))
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func nonEmptyFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Size() > 0
}

func isExecutable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Mode().Perm()&0o111 != 0
}

// validRef is the marker reference rule: non-empty, no '/', no "..", and the
// referenced snapshot must exist in BACKUP_DIR.
func (e *Engine) validRef(ref string) bool {
	return ref != "" && !strings.Contains(ref, "/") && !strings.Contains(ref, "..") && isFile(e.backup(ref))
}
