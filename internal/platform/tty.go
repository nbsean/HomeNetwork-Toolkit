package platform

import (
	"os"
	"os/exec"
	"strings"
)

// StdinIsTTY approximates bash `[[ -t 0 ]]` without ioctl (a TCGETS call
// would need unsafe, which is forbidden): fd 0 must be a character device
// whose /proc/self/fd/0 target is a terminal device node. /dev/null, pipes,
// files and sockets are never terminals.
func StdinIsTTY() bool {
	st, err := os.Stdin.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	target, err := os.Readlink("/proc/self/fd/0")
	if err != nil {
		return false
	}
	return IsTerminalPath(target)
}

// SetTTYEcho turns terminal echo off/on for the terminal on stdin via a
// shell-free exec of `stty -echo` / `stty echo` (stdin inherited, output
// discarded). This replaces bash `read -s` without ioctl (which would need
// unsafe). An error (stty missing or failing) means echo state is unknown:
// callers must fail closed and never read a secret with echo on.
func SetTTYEcho(on bool) error {
	arg := "-echo"
	if on {
		arg = "echo"
	}
	path, err := exec.LookPath("stty")
	if err != nil {
		return err
	}
	cmd := &exec.Cmd{Path: path, Args: []string{"stty", arg}, Stdin: os.Stdin}
	return cmd.Run()
}

// IsTerminalPath reports whether a device path names a terminal.
func IsTerminalPath(p string) bool {
	switch {
	case strings.HasPrefix(p, "/dev/pts/"), p == "/dev/console", p == "/dev/tty":
		return true
	case strings.HasPrefix(p, "/dev/tty"):
		return true // ttyN, ttyS*, ttyUSB*, ttyAMA*, ...
	}
	return false
}
