package platform

import (
	"os"
	"strconv"
	"strings"
)

// DefaultTaskRunDir is the blueprint §2.3 task slot directory.
const DefaultTaskRunDir = "/var/run/homenet"

// TaskRunDir returns $HOMENET_RUN_DIR or the §2.3 default. It reads no
// other environment and touches no file.
func TaskRunDir() string { return EnvOr("HOMENET_RUN_DIR", DefaultTaskRunDir) }

// Upgrading is checked after acquiring the task or transaction flock.
// The shell installer creates its temporary gate before probing both locks.
func Upgrading() bool {
	_, err := os.Lstat(TaskRunDir() + "/upgrade.guard")
	return !os.IsNotExist(err)
}

// SelfStartTicks returns this process's pid and its /proc starttime (field
// 22), the identity a task runner records so Status can detect a dead runner.
func SelfStartTicks() (int, string, bool) {
	pid := os.Getpid()
	st, ok := ProcStartTicks("/proc", strconv.Itoa(pid))
	return pid, st, ok
}

// ProcAlive reports whether the real /proc shows pid as a live process
// (state not Z/X) whose starttime equals start. A recycled pid, an exited
// process or a zombie all count as gone. It only reads /proc.
func ProcAlive(pid int, start string) bool {
	if pid <= 0 || start == "" {
		return false
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	s := strings.TrimSpace(string(b))
	rp := strings.LastIndex(s, ")")
	if rp < 0 || rp+2 > len(s) {
		return false
	}
	f := strings.Fields(s[rp+2:])
	if len(f) < 20 {
		return false
	}
	switch f[0] {
	case "Z", "X", "x":
		return false
	}
	return f[19] == start
}

// MaxProcScan bounds ProcArgvRunning: at most this many /proc/<pid>
// entries are inspected, each cmdline read capped at procCmdlineMax bytes.
const (
	MaxProcScan    = 4096
	procCmdlineMax = 4096
)

// ProcArgvRunning reports whether a process in the real /proc has seq as
// adjacent whole argv elements (NUL-split cmdline; never substring
// matching). Zombies have an empty cmdline and never match. It forks
// nothing and only reads. conclusive=false means the scan hit MaxProcScan
// or /proc was unreadable before finding a match: absence is not proven.
func ProcArgvRunning(seq ...string) (running, conclusive bool) {
	d, err := os.Open("/proc")
	if err != nil || len(seq) == 0 {
		return false, false
	}
	defer d.Close()
	names, err := d.Readdirnames(MaxProcScan + 64)
	if err != nil {
		return false, false
	}
	scanned := 0
	for _, n := range names {
		if !isDigits(n) {
			continue
		}
		if scanned++; scanned > MaxProcScan {
			return false, false
		}
		if argvContains(readCmdline("/proc/"+n+"/cmdline"), seq) {
			return true, true
		}
	}
	more, _ := d.Readdirnames(1)
	return false, len(more) == 0
}

func readCmdline(p string) []string {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, procCmdlineMax)
	n, _ := f.Read(b)
	if n == 0 {
		return nil
	}
	return strings.Split(strings.TrimRight(string(b[:n]), "\x00"), "\x00")
}

func argvContains(argv, seq []string) bool {
	for i := 0; i+len(seq) <= len(argv); i++ {
		ok := true
		for j := range seq {
			if argv[i+j] != seq[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
