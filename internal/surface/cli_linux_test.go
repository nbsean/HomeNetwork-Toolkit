//go:build linux

package surface

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// cliRun runs this test image as the Go homenet CLI (see TestMain).
func cliRun(t *testing.T, env []string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(append(os.Environ(), "SURFACE_TEST_AS_HOMENET=1"), env...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	_ = cmd.Run()
	return o.String(), e.String(), cmd.ProcessState.ExitCode()
}

// bashRun returns the bash reference homenet result (CLI golden sample):
// frozen under testdata/bash-golden, live only while recording (PR-G4).
func bashRun(t *testing.T, g *bashGolden, env []string, args ...string) (string, string, int) {
	t.Helper()
	return g.run(fmt.Sprintf("%q", args), func() (string, string, int) {
		p, _ := filepath.Abs(filepath.Join("..", "..", "homenet"))
		cmd := exec.Command(p, args...)
		cmd.Env = append(os.Environ(), env...)
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		_ = cmd.Run()
		return o.String(), e.String(), cmd.ProcessState.ExitCode()
	})
}

// goRun is cliRun with the golden placeholders applied, so it compares
// against the frozen bash bytes.
func goRun(t *testing.T, g *bashGolden, env []string, args ...string) (string, string, int) {
	t.Helper()
	o, e, c := cliRun(t, env, args...)
	return g.norm(o), g.norm(e), c
}

func sameAsBash(t *testing.T, g *bashGolden, env []string, args ...string) {
	t.Helper()
	bo, be, bc := bashRun(t, g, env, args...)
	gso, gse, gc := goRun(t, g, env, args...)
	if bo != gso || be != gse || bc != gc {
		t.Errorf("%q differs from bash:\nbash rc=%d out=%q err=%q\ngo   rc=%d out=%q err=%q", args, bc, bo, be, gc, gso, gse)
	}
}

// TestCLIHelpAndUnknownMatchBash: usage text, the help aliases, global flags
// in any position and the unknown-subcommand error are byte-identical to
// bash (homenet:101-121, 3229-3236, 3262-3263).
func TestCLIHelpAndUnknownMatchBash(t *testing.T) {
	g := newBashGolden(t)
	for _, args := range [][]string{
		{"help"}, {"-h"}, {"--help"}, {"--dry-run", "help"}, {"help", "--non-interactive", "--dry-run"},
		{"bogus"}, {"--dry-run", "bogus", "x"}, {"Help"}, {"--non-interactive", "--version"},
	} {
		sameAsBash(t, g, nil, args...)
	}
	if o, _, c := cliRun(t, nil, "help"); c != 0 || o != cliUsage {
		t.Fatalf("help: rc=%d %q", c, o)
	}
}

// TestCLILocateCfgMatchesBash pins the __test_locate_cfg output format
// (homenet:3251-3257) against bash on the env-driven seams.
func TestCLILocateCfgMatchesBash(t *testing.T) {
	oc := t.TempDir()
	os.MkdirAll(filepath.Join(oc, "config"), 0o700)
	cfg := filepath.Join(oc, "config", "a.yaml")
	os.WriteFile(cfg, []byte("mixed-port: 7890\n"), 0o600)
	outside := filepath.Join(t.TempDir(), "b.yaml")
	os.WriteFile(outside, []byte("mixed-port: 7890\n"), 0o600)
	os.Symlink(cfg, filepath.Join(oc, "config", "link.yaml"))
	g := newBashGolden(t, oc, filepath.Dir(outside))
	base := []string{"OPENCLASH_DIR=" + oc}
	cases := []struct {
		env  []string
		args []string
	}{
		{[]string{"RUNTIME_ACTIVE_CFG=" + cfg}, nil},
		{[]string{"RUNTIME_ACTIVE_CFG=config/a.yaml"}, []string{"0"}},
		{[]string{"RUNTIME_ACTIVE_CFG=" + outside}, nil},
		{[]string{"RUNTIME_ACTIVE_CFG=" + filepath.Join(oc, "config", "link.yaml")}, nil},
		{[]string{"RUNTIME_PROC_CMD=true", "PROBE_SERVICE_CMD=true"}, []string{"0", cfg}},
		{[]string{"RUNTIME_PROC_CMD=true", "PROBE_SERVICE_CMD=true"}, []string{"1", cfg}},
		{[]string{"RUNTIME_PROC_CMD=printf '%s\\n' '/x/clash -f " + cfg + "'"}, nil},
	}
	for _, tc := range cases {
		sameAsBash(t, g, append(append([]string{}, base...), tc.env...), append([]string{"__test_locate_cfg"}, tc.args...)...)
	}
}

func shareWith(t *testing.T, rel string) string {
	t.Helper()
	share := t.TempDir()
	p := filepath.Join(share, filepath.FromSlash(rel))
	os.MkdirAll(filepath.Dir(p), 0o700)
	os.WriteFile(p, []byte("printf 'pid=%s argc=%s args=%s\\n' \"$$\" \"$#\" \"$*\"\n"), 0o600)
	return share
}

// TestCLIExecLegacyReplacesProcess: backup/diag forward the positional
// arguments without the global flags, audit forwards none; the script runs
// in the same PID (exec, not a child) from $HOMENET_SHARE_DIR, never via the
// bash homenet front end.
func TestCLIExecLegacyReplacesProcess(t *testing.T) {
	for _, tc := range []struct {
		rel  string
		args []string
		want string
	}{
		{"backup/backup-manager.sh", []string{"--dry-run", "backup", "list", "--keep", "3"}, "argc=3 args=list --keep 3"},
		{"network/net-diag.sh", []string{"diag", "--non-interactive", "a b"}, "argc=1 args=a b"},
		{"security/security-audit.sh", []string{"audit", "x", "y"}, "argc=0 args="},
	} {
		share := shareWith(t, tc.rel)
		cmd := exec.Command(os.Args[0], tc.args...)
		cmd.Env = append(os.Environ(), "SURFACE_TEST_AS_HOMENET=1", "HOMENET_SHARE_DIR="+share)
		var o bytes.Buffer
		cmd.Stdout = &o
		if err := cmd.Run(); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		want := "pid=" + strconv.Itoa(cmd.Process.Pid) + " " + tc.want + "\n"
		if o.String() != want {
			t.Errorf("%v: got %q want %q", tc.args, o.String(), want)
		}
	}
}

func TestCLIExecLegacyMissingScriptFails(t *testing.T) {
	_, e, c := cliRun(t, []string{"HOMENET_SHARE_DIR=" + t.TempDir()}, "backup", "list")
	if c != 1 || !strings.HasPrefix(e, "[homenet][ERR] 未找到 exec-legacy 脚本: ") {
		t.Fatalf("rc=%d err=%q", c, e)
	}
}

// TestCLISignalBeforeTransactionExits130 ports _homenet_on_signal: a SIGINT
// outside any transaction prints the bash warning and exits 130 (SIGTERM:
// 143), immediately, without waiting for the foreground child.
func TestCLISignalBeforeTransactionExits130(t *testing.T) {
	oc := t.TempDir()
	os.MkdirAll(filepath.Join(oc, "config"), 0o700)
	cfg := filepath.Join(oc, "config", "a.yaml")
	os.WriteFile(cfg, []byte("mixed-port: 7890\n"), 0o600)
	for sig, want := range map[syscall.Signal]int{syscall.SIGINT: 130, syscall.SIGTERM: 143} {
		cmd := exec.Command(os.Args[0], "probe")
		cmd.Env = append(os.Environ(), "SURFACE_TEST_AS_HOMENET=1", "OPENCLASH_DIR="+oc,
			"RUNTIME_ACTIVE_CFG="+cfg, "PROBE_SERVICE_CMD=sleep 20", "PROBE_ATTEMPTS=1")
		var e bytes.Buffer
		cmd.Stderr = &e
		cmd.WaitDelay = time.Second
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(400 * time.Millisecond)
		start := time.Now()
		cmd.Process.Signal(sig)
		cmd.Wait()
		name := map[syscall.Signal]string{syscall.SIGINT: "INT", syscall.SIGTERM: "TERM"}[sig]
		if c := cmd.ProcessState.ExitCode(); c != want || !strings.Contains(e.String(), "[homenet][WARN] 收到中断信号 SIG"+name+"，已清理临时文件并中止。") {
			t.Fatalf("%v: rc=%d err=%q", sig, c, e.String())
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("%v: exit took %v", sig, time.Since(start))
		}
	}
}

// TestCLIUmask077: the CLI entry forces umask 077 even when the caller has
// 022 (direct invocation without the bash seam); the exec'd legacy script
// inherits it. File-mode proofs for sync/apply/task_start on the real binary
// live in tests/test_go_cli_umask.py.
func TestCLIUmask077(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	d := t.TempDir()
	share := filepath.Join(d, "share")
	os.MkdirAll(filepath.Join(share, "backup"), 0o700)
	os.WriteFile(filepath.Join(share, "backup", "backup-manager.sh"), []byte("umask\n"), 0o600)
	o, e, c := cliRun(t, []string{"HOMENET_SHARE_DIR=" + share}, "backup")
	if c != 0 || strings.TrimSpace(o) != "0077" {
		t.Fatalf("umask inherited by exec-legacy: rc=%d out=%q err=%q", c, o, e)
	}
}
