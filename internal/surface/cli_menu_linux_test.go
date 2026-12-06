//go:build linux

package surface

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func runWithStdin(t *testing.T, env []string, stdin string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(append(os.Environ(), "SURFACE_TEST_AS_HOMENET=1"), env...)
	cmd.Stdin = strings.NewReader(stdin)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	_ = cmd.Run()
	return o.String(), e.String(), cmd.ProcessState.ExitCode()
}

// TestCLIMenu: banner, invalid option, EOF / 0 exit with the last non-zero
// child code, and a failing child (sync on an unmanaged router) reported
// with its exit code.
func TestCLIMenu(t *testing.T) {
	b := newCLIBox(t)
	o, _, c := runWithStdin(t, b.env, "0\n")
	if c != 0 || !strings.Contains(o, "1) sync") || !strings.Contains(o, "5) adopt") || strings.Contains(o, "init") {
		t.Fatalf("banner: rc=%d %q", c, o)
	}
	if o, _, c := runWithStdin(t, b.env, "x\n0\n", "menu"); c != 1 || !strings.Contains(o, "无效选项，请输入 0-6") {
		t.Fatalf("invalid option: rc=%d %q", c, o)
	}
	_, e, c := runWithStdin(t, b.env, "1\n0\n")
	if c != 1 || !strings.Contains(e, "[homenet][WARN] 菜单操作 'sync' 执行失败（退出码: 1）") || !strings.Contains(e, "尚未由 HomeNet 管理") {
		t.Fatalf("failing child: rc=%d err=%q", c, e)
	}
}

// TestMenuChildSeesUnreadStdin: the parent reads stdin one byte at a time,
// so a child inheriting it receives exactly the bytes after the choice.
func TestMenuChildSeesUnreadStdin(t *testing.T) {
	r, w, _ := os.Pipe()
	w.WriteString("1\nREST-FOR-CHILD\n")
	w.Close()
	defer r.Close()
	lr := newLineReader(r)
	if l, ok := lr.readLine(); !ok || l != "1" {
		t.Fatalf("first line %q", l)
	}
	cmd := exec.Command("/bin/sh", "-c", "read x; printf '%s' \"$x\"")
	cmd.Stdin = r
	o, err := cmd.Output()
	if err != nil || string(o) != "REST-FOR-CHILD" {
		t.Fatalf("child read %q (%v)", o, err)
	}
}
