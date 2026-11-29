//go:build linux

package platform

import (
	"os"
	"os/exec"
	"syscall"
)

// SpawnDetached starts path in a new session (Setsid) with stdin/stdout/
// stderr all on /dev/null (P0: never hold rpcd's pipes open) and hands extra
// files (e.g. the task.lock fd) to the child as fd 3.. . The child is released
// immediately; the caller never waits on it.
func SpawnDetached(path string, args, env []string, extra []*os.File) (int, error) {
	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer devnull.Close()
	cmd := &exec.Cmd{
		Path:        path,
		Args:        append([]string{path}, args...),
		Env:         env,
		Stdin:       devnull,
		Stdout:      devnull,
		Stderr:      devnull,
		ExtraFiles:  extra,
		SysProcAttr: &syscall.SysProcAttr{Setsid: true},
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}

// SetUmask077 sets the process umask to 077 (bash `umask 077`, homenet:11),
// so files and directories the process creates are never group/world
// accessible whatever umask the caller had.
func SetUmask077() { syscall.Umask(0o077) }

// ExecReplace replaces the current process image (exec-legacy for backup/
// audit/diag). It only returns on failure.
func ExecReplace(path string, argv, env []string) error {
	return syscall.Exec(path, argv, env)
}
