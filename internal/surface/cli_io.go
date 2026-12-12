package surface

import (
	"io"
	"os"
	"sync"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/txn"
)

// cli is one native CLI invocation: the single redacting stdout/stderr
// wrapper (blueprint §2.4 I1), the global flags and the signal owner.
type cli struct {
	flags cliFlags

	mu         sync.Mutex
	outW, errW io.Writer // redact.NewWriter over fd 1 / fd 2
	stdin      *lineReader

	engMu   sync.Mutex
	eng     *txn.Engine // transaction owner, once one exists
	echoOff bool        // terminal echo disabled for a secret read (engMu)
}

// Terminal seams (package variables so _test.go files can substitute them;
// production never reads them from the environment).
var (
	stdinIsTTY = platform.StdinIsTTY
	setTTYEcho = platform.SetTTYEcho
	osExit     = os.Exit
)

func newCLI(f cliFlags) *cli {
	return &cli{
		flags: f,
		outW:  redact.NewWriter(os.Stdout),
		errW:  redact.NewWriter(os.Stderr),
		stdin: newLineReader(os.Stdin),
	}
}

// write sends s through the redacting line writer of one stream.
func (c *cli) write(w io.Writer, s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, _ = io.WriteString(w, s)
}

//go:noinline
func (c *cli) stdout(s string) { c.write(c.outW, s) }

// rawOut writes s to fd 1 unredacted: inbound export/rotate only after guardMethod accepted the body;
// nezha export (cli_nezha.go) without guardMethod, printing only nezha.NodeURI links of a cached
// export that nezha.ParseExport accepted (its private-marker scan already ran; same intent).
func (c *cli) rawOut(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	flushWriter(c.outW)
	_, _ = os.Stdout.WriteString(s)
}

//go:noinline
func (c *cli) stderr(s string) { c.write(c.errW, s) }

// log / warn / err are the bash helpers (homenet:52-54). err only prints;
// the caller returns exit 1.

//go:noinline
func (c *cli) log(s string)  { c.stdout("[homenet] " + s + "\n") }
func (c *cli) warn(s string) { c.stderr("[homenet][WARN] " + s + "\n") }

//go:noinline
func (c *cli) err(s string) { c.stderr("[homenet][ERR] " + s + "\n") }

// prompt mirrors bash `read -p`: the prompt goes to stderr, without a
// trailing newline, and only when stdin is a terminal (so piped menu input
// prints no prompt, exactly like bash).
func (c *cli) prompt(s string) {
	if !stdinIsTTY() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	flushWriter(c.outW)
	flushWriter(c.errW)
	_, _ = os.Stderr.WriteString(redact.Redact(s))
}

// lineReader reads stdin one byte at a time like bash `read`, so a child
// process that inherits stdin sees exactly the bytes not yet consumed.
type lineReader struct{ f *os.File }

func newLineReader(f *os.File) *lineReader { return &lineReader{f: f} }

// readLine is `read -r`: ok=false at EOF/error (the partial line, if any,
// is still returned, like bash assigning it before returning non-zero).
func (r *lineReader) readLine() (string, bool) {
	var b []byte
	one := make([]byte, 1)
	for {
		n, err := r.f.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				return string(b), true
			}
			b = append(b, one[0])
			continue
		}
		if err != nil {
			return string(b), false
		}
	}
}

// flush emits buffered partial lines on both streams (before exit/exec).
func (c *cli) flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	flushWriter(c.outW)
	flushWriter(c.errW)
}

func flushWriter(w io.Writer) {
	if f, ok := w.(interface{ Flush() error }); ok {
		_ = f.Flush()
	}
}

// installSignals ports the global traps (homenet:97-99) with a single
// signal.Notify that stays installed until the process exits: it is never
// Stopped or Reset (docs/known-issues/tx-recovery-signal-race.md). Once a
// transaction has begun, every INT/TERM is routed to txn (TakeSignal), which
// owns recovery, duplicate suppression and the commit window. Before that,
// the bash `_homenet_on_signal` path runs: remove the engine's temp dirs,
// warn, then exit 130 / 143.
func (c *cli) installSignals() {
	ch := make(chan os.Signal, 8)
	platform.NotifyTxSignals(ch)
	go func() {
		for s := range ch {
			c.onSignal(platform.SignalName(s))
		}
	}()
}

func (c *cli) onSignal(name string) {
	c.engMu.Lock()
	e := c.eng
	c.engMu.Unlock()
	if e != nil && e.TakeSignal(name) {
		return
	}
	c.restoreEcho()
	// Exiting from this goroutine skips the creators' defers: remove the
	// engine's registered temp dirs first so the message below is true
	// (known difference #8). e may be nil; CleanupTemps is nil-safe.
	e.CleanupTemps()
	c.warn("收到中断信号 SIG" + name + "，已清理临时文件并中止。")
	c.flush()
	if name == "INT" {
		osExit(130)
		return
	}
	osExit(143)
}

// echoDisabling marks echo as (about to be) off before stty -echo runs, so
// a signal arriving in between still restores it.
func (c *cli) echoDisabling(off bool) {
	c.engMu.Lock()
	c.echoOff = off
	c.engMu.Unlock()
}

// restoreEcho turns terminal echo back on if a secret read disabled it
// (after each secret, on read error and on the INT/TERM exit path). A
// failure only warns; it never changes the exit code.
func (c *cli) restoreEcho() {
	c.engMu.Lock()
	off := c.echoOff
	c.echoOff = false
	c.engMu.Unlock()
	if off && setTTYEcho(true) != nil {
		c.warn("恢复终端回显失败，请手动执行 stty echo")
	}
}

// newEngine builds the CLI transaction engine: CLI env seams (including
// PROBE_SERVICE_CMD / RUNTIME_PROC_CMD, §2.1.4), all output through the I1
// wrapper, signals routed from installSignals.
func (c *cli) newEngine() *txn.Engine {
	e := &txn.Engine{
		Env: platform.LoadCLIEnv(), Run: platform.ExecRunner{}, DryRun: c.flags.dryRun,
		Log: c.log, Warn: c.warn, Err: c.err,
		RawErr: c.stderr, Out: c.stdout,
		RoutedSignals: true,
	}
	c.engMu.Lock()
	c.eng = e
	c.engMu.Unlock()
	return e
}
