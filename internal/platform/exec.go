package platform

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Runner is the frozen blueprint §2.5 shell-free exec seam.
type Runner interface {
	Run(ctx context.Context, name string, args []string, stdin []byte) (stdout, stderr []byte, code int, err error)
}

// ExecRunner runs platform tools (uci, init scripts, curl, ...) without a
// shell; PATH lookup preserves the test stub seams.
type ExecRunner struct {
	Env []string // nil = inherit
	Dir string
}

// newCmd builds an exec.Cmd with explicit streams via a composite literal
// (PATH lookup reuses exec.Command's resolution, including its Err).
func newCmd(name string, args, env []string, dir string, in io.Reader, out, errw io.Writer) *exec.Cmd {
	base := exec.Command(name, args...)
	return &exec.Cmd{
		Path: base.Path, Args: base.Args, Err: base.Err,
		Env: env, Dir: dir,
		Stdin: in, Stdout: out, Stderr: errw,
		// A daemonizing child (e.g. `/etc/init.d/openclash start`) may leave
		// a grandchild holding the captured pipes; never wait on it forever.
		WaitDelay: childPipeWaitDelay,
	}
}

const childPipeWaitDelay = 2 * time.Second

// Run executes name with args. code is the process exit status; err is only
// set when the process could not be started or ctx expired (child killed).
func (r ExecRunner) Run(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, int, error) {
	var in io.Reader
	if stdin != nil {
		in = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd := newCmd(name, args, r.Env, r.Dir, in, &out, &errb)
	if err := cmd.Start(); err != nil {
		return nil, nil, -1, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-done
		return out.Bytes(), errb.Bytes(), -1, ctx.Err()
	}
	code, err := exitStatus(cmd, err)
	return out.Bytes(), errb.Bytes(), code, err
}

// exitStatus maps cmd.Wait's error to (code, err). exec.ErrWaitDelay only
// means a grandchild still held the captured pipes after the child itself
// exited normally; the real exit status is in ProcessState, so a daemonizing
// init script that exits 0 is a success, not -1.
func exitStatus(cmd *exec.Cmd, err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil {
		return cmd.ProcessState.ExitCode(), nil
	}
	return -1, err
}

// RunInherit runs name with args in the foreground without capturing its
// output: the child writes straight to this process's stdout/stderr (stdin
// is /dev/null, like a bash `&` job). This is how bash `_run_interruptible`
// runs `/etc/init.d/* stop|start|reload`, so a daemonizing grandchild that
// keeps the streams open can neither stall Wait nor get SIGPIPE.
//
// Redaction (blueprint §2.4): in CLI mode init-script output goes directly
// to the terminal, exactly as with bash (it is not an engine-rendered line);
// in `__task-run` mode the process stdio is already /dev/null (§2.3), so
// nothing reaches a task file or log_tail through this path.
//
// code is the exit status; err is set only when the process could not be
// started or ctx expired (child killed).
func RunInherit(ctx context.Context, name string, args []string) (int, error) {
	out, errw := inheritedStdio()
	cmd := newCmd(name, args, nil, "", nil, out, errw)
	if err := cmd.Start(); err != nil {
		return -1, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return exitStatus(cmd, err)
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-done
		return -1, ctx.Err()
	}
}

// RunStdinInherit is bash `out=$(cmd args...)`: stdin is inherited from
// this process (like the bash child), stdout and stderr are captured. Used
// for the pull-vps ssh/dbclient fetch; nothing is passed via argv beyond
// what bash passes.
func RunStdinInherit(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
	var out, errb bytes.Buffer
	cmd := newCmd(name, args, nil, "", os.Stdin, &out, &errb)
	if err := cmd.Start(); err != nil {
		return nil, nil, -1, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		code, err := exitStatus(cmd, err)
		return out.Bytes(), errb.Bytes(), code, err
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-done
		return out.Bytes(), errb.Bytes(), -1, ctx.Err()
	}
}

// RunForeground runs name in the foreground with stdin, stdout and stderr
// all inherited (bash running "$0" ... as a simple command; the menu). The
// exit code of a signal-killed child is 128+signo like bash `$?`.
func RunForeground(ctx context.Context, name string, args []string) (int, error) {
	out, errw := inheritedStdio()
	cmd := newCmd(name, args, nil, "", os.Stdin, out, errw)
	cmd.WaitDelay = 0
	if err := cmd.Start(); err != nil {
		return -1, err
	}
	err := cmd.Wait()
	if n, ok := killedBySignal(cmd.ProcessState); ok {
		return 128 + n, nil
	}
	return exitStatus(cmd, err)
}

// RunShell executes a user-supplied command string via /bin/sh -c. Only the
// CLI honours PROBE_SERVICE_CMD / RUNTIME_PROC_CMD (blueprint §2.1.4).
func RunShell(ctx context.Context, script string) ([]byte, int) {
	out, _, code, err := ExecRunner{}.Run(ctx, "/bin/sh", []string{"-c", script}, nil)
	if err != nil {
		return out, -1
	}
	return out, code
}

// LookPath resolves a command on PATH ("" when missing).
func LookPath(name string) string {
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

// WriteFileAtomic writes data to path via tmp -> fsync -> rename with mode.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp.")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := writeSyncClose(f, data, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

func writeSyncClose(f *os.File, data []byte, mode os.FileMode) error {
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ProcStartTicks returns field 22 (starttime) of <procRoot>/<pid>/stat,
// parsed after the last ')' exactly like the bash reference. ok=false when
// unreadable or non-numeric.
func ProcStartTicks(procRoot, pid string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(procRoot, pid, "stat"))
	if err != nil {
		return "", false
	}
	s := strings.TrimSpace(string(b))
	rp := strings.LastIndex(s, ")")
	if rp < 0 || rp+2 > len(s) {
		return "", false
	}
	fields := strings.Fields(s[rp+2:])
	if len(fields) < 20 || !isDigits(fields[19]) {
		return "", false
	}
	return fields[19], true
}
