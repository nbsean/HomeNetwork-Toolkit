//go:build linux

package surface

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runWithStdin runs Go live; the bash side is the frozen golden (live only
// while recording). Both are returned normalised.
func runWithStdin(t *testing.T, g *bashGolden, bash bool, env []string, stdin string, args ...string) (string, string, int) {
	t.Helper()
	live := func() (string, string, int) {
		var cmd *exec.Cmd
		if bash {
			p, _ := filepath.Abs(filepath.Join("..", "..", "homenet"))
			cmd = exec.Command(p, args...)
			cmd.Env = append(os.Environ(), env...)
		} else {
			cmd = exec.Command(os.Args[0], args...)
			cmd.Env = append(append(os.Environ(), "SURFACE_TEST_AS_HOMENET=1"), env...)
		}
		cmd.Stdin = strings.NewReader(stdin)
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		_ = cmd.Run()
		return o.String(), e.String(), cmd.ProcessState.ExitCode()
	}
	if bash {
		return g.run(fmt.Sprintf("menu %q stdin=%q", args, stdin), live)
	}
	o, e, c := live()
	return g.norm(o), g.norm(e), c
}

// TestCLIMenuMatchesBash: run_menu (homenet:3189-3237) with piped stdin:
// banner, no prompt (stdin is not a tty), invalid option, child commands
// re-executed with the global flags, the failure WARN with the child exit
// code, last non-zero code on EOF / 0, and the bare no-argument entry.
func TestCLIMenuMatchesBash(t *testing.T) {
	b := newCLIBox(t)
	g := newBashGolden(t, b.root)
	out := filepath.Join(b.cfgDir, "OpenClash-v3.1.2-Export.yaml")
	cases := []struct {
		stdin string
		args  []string
	}{
		{"0\n", nil},
		{"x\n0\n", []string{"menu"}},
		{"6\n0\n", []string{"--dry-run"}},
		{"6\n", []string{"menu"}},
		{"x\n6\n", []string{"--dry-run", "menu"}},
		{"", nil},
		{"9x\n\n0\n", nil},
	}
	for _, tc := range cases {
		os.Remove(out)
		bo, be, bc := runWithStdin(t, g, true, b.env, tc.stdin, tc.args...)
		os.Remove(out)
		gso, gse, gc := runWithStdin(t, g, false, b.env, tc.stdin, tc.args...)
		if bo != gso || be != gse || bc != gc {
			t.Errorf("menu %q %q differs:\nbash rc=%d out=%q err=%q\ngo   rc=%d out=%q err=%q", tc.args, tc.stdin, bc, bo, be, gc, gso, gse)
		}
	}
	// A failing child: missing secrets -> export exits 1 -> WARN + rc 1.
	os.Remove(b.secrets)
	bo, be, bc := runWithStdin(t, g, true, b.env, "6\n0\n")
	gso, gse, gc := runWithStdin(t, g, false, b.env, "6\n0\n")
	if bo != gso || be != gse || bc != gc || gc != 1 || !strings.Contains(gse, "[homenet][WARN] 菜单操作 'export' 执行失败（退出码: 1）") {
		t.Errorf("failing child differs:\nbash rc=%d out=%q err=%q\ngo   rc=%d out=%q err=%q", bc, bo, be, gc, gso, gse)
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
