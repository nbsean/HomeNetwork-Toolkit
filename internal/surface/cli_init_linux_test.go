//go:build linux

package surface

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// initScenario resets the box to one starting state before each run.
type initScenario struct {
	name  string
	args  []string
	setup func(b *cliBox)
}

func initTreeState(b *cliBox) string {
	var s strings.Builder
	sec, _ := os.ReadFile(b.secrets)
	s.WriteString("secrets=" + string(sec) + "\n")
	for _, d := range []string{b.sec, b.rule, b.cfgDir, b.bdir} {
		if st, err := os.Stat(d); err == nil {
			s.WriteString(d + " " + st.Mode().String() + "\n")
		} else {
			s.WriteString(d + " absent\n")
		}
	}
	if st, err := os.Stat(b.secrets); err == nil {
		s.WriteString("secrets mode " + st.Mode().String() + "\n")
	}
	l, err := os.Readlink(filepath.Join(b.rule, "high_risk_custom.yaml"))
	s.WriteString("link=" + l + " " + errString(err) + "\n")
	return s.String()
}

func errString(err error) string {
	if err == nil {
		return "ok"
	}
	return "err"
}

// TestCLIInitMatchesBash: cmd_init (homenet:226-270) — dry-run with and
// without an existing file, --non-interactive create, incremental merge,
// nothing-to-merge, high-risk symlink maintenance, and stdin not a tty
// (no [y/N] prompt) — streams, exit code and the resulting tree identical.
func TestCLIInitMatchesBash(t *testing.T) {
	b := newCLIBox(t)
	g := newBashGolden(t, b.root)
	full, _ := os.ReadFile(filepath.Join("..", "..", "openclash", "secrets.example.yaml"))
	fresh := func(*cliBox) {
		os.RemoveAll(b.oc)
		os.RemoveAll(b.bdir)
	}
	partial := func(*cliBox) {
		fresh(b)
		os.MkdirAll(b.sec, 0o755)
		os.WriteFile(b.secrets, []byte("controller_secret: \"KeepMe1234567890abc\"\n"), 0o644)
	}
	complete := func(*cliBox) {
		fresh(b)
		os.MkdirAll(b.sec, 0o700)
		os.WriteFile(b.secrets, full, 0o600)
		os.WriteFile(filepath.Join(b.sec, "high_risk_custom.yaml"), []byte("payload: []\n"), 0o600)
		os.MkdirAll(b.rule, 0o700)
		os.Symlink("stale-target", filepath.Join(b.rule, "high_risk_custom.yaml"))
	}
	for _, sc := range []initScenario{
		{"dry-run fresh", []string{"init", "--dry-run"}, fresh},
		{"dry-run partial", []string{"--dry-run", "init"}, partial},
		{"create", []string{"init", "--non-interactive"}, fresh},
		{"create interactive-allowed but no tty", []string{"init"}, fresh},
		{"merge partial", []string{"init", "--non-interactive"}, partial},
		{"complete + relink", []string{"init"}, complete},
	} {
		sc.setup(b)
		bo, be, bc := bashRun(t, g, b.env, sc.args...)
		bt := g.state("tree "+sc.name, func() string { return initTreeState(b) })
		sc.setup(b)
		gso, gse, gc := goRun(t, g, b.env, sc.args...)
		gt := g.norm(initTreeState(b))
		if bo != gso || be != gse || bc != gc || bt != gt {
			t.Errorf("%s differs:\nbash rc=%d out=%q err=%q\ngo   rc=%d out=%q err=%q\nbash tree:\n%s\ngo tree:\n%s", sc.name, bc, bo, be, gc, gso, gse, bt, gt)
		}
	}
}

// ttyFixture runs fillSecrets in-process with stdin = a pipe carrying input
// and the terminal seams substituted (stdin is a tty; stty calls recorded).
type ttyFixture struct {
	c         *cli
	out, errb bytes.Buffer
	echo      []bool
	echoErr   error
	exitCode  int
	file      string
	onEchoOff func()
}

func newTTYFixture(t *testing.T, input string) *ttyFixture {
	t.Helper()
	f := &ttyFixture{exitCode: -1, file: filepath.Join(t.TempDir(), "secrets.yaml")}
	os.WriteFile(f.file, []byte("controller_secret: \"<INPUT_X>\"\nsubscriptions:\n  primary: \"<INPUT_S>\"\ngist:\n  token: \"\"\n  raw_url: \"a\"\n  rules:\n    - name: \"r\"\n      raw_url: \"b\"\n"), 0o600)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.WriteString(input)
	w.Close()
	t.Cleanup(func() { r.Close() })
	f.c = &cli{outW: &f.out, errW: &f.errb, stdin: newLineReader(r)}
	oldTTY, oldEcho, oldExit := stdinIsTTY, setTTYEcho, osExit
	t.Cleanup(func() { stdinIsTTY, setTTYEcho, osExit = oldTTY, oldEcho, oldExit })
	stdinIsTTY = func() bool { return true }
	setTTYEcho = func(on bool) error {
		f.echo = append(f.echo, on)
		if !on && f.onEchoOff != nil {
			f.onEchoOff()
		}
		if f.echoErr != nil && !on {
			return f.echoErr
		}
		return nil
	}
	osExit = func(code int) { f.exitCode = code }
	return f
}

func (f *ttyFixture) secrets() string { b, _ := os.ReadFile(f.file); return string(b) }

func boolsEq(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestInitFillSecretsEchoOrderAndWrite: echo off -> read -> echo on for
// each of the 3 secrets (restored after each one), raw_url read with echo
// on; values land in the file (0600, raw_url on every rule line).
func TestInitFillSecretsEchoOrderAndWrite(t *testing.T) {
	f := newTTYFixture(t, "CtrlCanary12345\nhttps://sub.example.invalid/x\nghp_TOKENCANARY\nhttps://raw.example.invalid/r\n")
	if code := fillSecrets(f.c, f.file); code != 0 {
		t.Fatalf("rc=%d err=%q", code, f.errb.String())
	}
	if want := []bool{false, true, false, true, false, true}; !boolsEq(f.echo, want) {
		t.Fatalf("echo calls %v, want %v", f.echo, want)
	}
	s := f.secrets()
	for _, want := range []string{`controller_secret: "CtrlCanary12345"`, `  primary: "https://sub.example.invalid/x"`,
		`  token: "ghp_TOKENCANARY"`, `  raw_url: "https://raw.example.invalid/r"` + "\n  rules:\n    - name: \"r\"\n      raw_url: \"https://raw.example.invalid/r\""} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if st, _ := os.Stat(f.file); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	if strings.Contains(f.out.String()+f.errb.String(), "CtrlCanary12345") || strings.Contains(f.out.String()+f.errb.String(), "TOKENCANARY") {
		t.Errorf("secret echoed to output: %q / %q", f.out.String(), f.errb.String())
	}
	if !strings.HasSuffix(f.out.String(), "（chmod 600）。其余字段（如 vps_nodes / personal_domains）可直接编辑该文件补全。\n") {
		t.Errorf("out=%q", f.out.String())
	}
}

// TestInitFillSecretsReadErrorRestoresEcho: EOF on the 2nd secret: echo is
// restored, nothing is written, exit 1 (bash read under set -e).
func TestInitFillSecretsReadErrorRestoresEcho(t *testing.T) {
	f := newTTYFixture(t, "only-one\n")
	before := f.secrets()
	if code := fillSecrets(f.c, f.file); code != 1 {
		t.Fatalf("rc=%d", code)
	}
	if want := []bool{false, true, false, true}; !boolsEq(f.echo, want) {
		t.Fatalf("echo calls %v, want %v", f.echo, want)
	}
	if f.secrets() != before {
		t.Fatal("file changed after read error")
	}
}

// TestInitFillSecretsSignalRestoresEcho: INT while echo is off goes
// through cli.onSignal, which restores echo before the 130 exit.
func TestInitFillSecretsSignalRestoresEcho(t *testing.T) {
	f := newTTYFixture(t, "a\nb\nc\n\n")
	f.onEchoOff = func() {
		f.onEchoOff = nil
		f.c.onSignal("INT")
	}
	fillSecrets(f.c, f.file)
	if f.exitCode != 130 {
		t.Fatalf("exit %d", f.exitCode)
	}
	if len(f.echo) < 2 || f.echo[0] || !f.echo[1] {
		t.Fatalf("echo not restored on signal: %v", f.echo)
	}
	if !strings.Contains(f.errb.String(), "[homenet][WARN] 收到中断信号 SIGINT") {
		t.Fatalf("err=%q", f.errb.String())
	}
}

// TestInitFillSecretsNoSttyFailsClosed: echo cannot be disabled -> WARN,
// nothing read from stdin, file untouched, rc 0 (same as answering N).
func TestInitFillSecretsNoSttyFailsClosed(t *testing.T) {
	f := newTTYFixture(t, "SHOULD-NOT-BE-READ\n")
	f.echoErr = errors.New("stty: not found")
	before := f.secrets()
	if code := fillSecrets(f.c, f.file); code != 0 {
		t.Fatalf("rc=%d", code)
	}
	if !strings.Contains(f.errb.String(), "[homenet][WARN] "+echoSkipWarn+"\n") {
		t.Fatalf("err=%q", f.errb.String())
	}
	if f.secrets() != before {
		t.Fatal("file changed")
	}
	if rest, _ := f.c.stdin.readLine(); rest != "SHOULD-NOT-BE-READ" {
		t.Fatalf("stdin was consumed: next line %q", rest)
	}
}

// TestInitFillSecretsAllEmpty: four empty answers keep the file as is.
func TestInitFillSecretsAllEmpty(t *testing.T) {
	f := newTTYFixture(t, "\n\n\n\n")
	before := f.secrets()
	if code := fillSecrets(f.c, f.file); code != 0 {
		t.Fatalf("rc=%d", code)
	}
	if !strings.HasSuffix(f.out.String(), "[homenet] 未输入新值，保持 "+f.file+" 原样。\n") || f.secrets() != before {
		t.Fatalf("out=%q", f.out.String())
	}
}

// TestInitSecretsNeverInChildArgv: with the real SetTTYEcho and a stty stub
// on PATH that logs its argv, the only children are `stty -echo|echo`;
// the canary values never reach any argv.
func TestInitSecretsNeverInChildArgv(t *testing.T) {
	f := newTTYFixture(t, "CANARYCTRLzz81\nCANARYSUBzz82\nCANARYPATzz83\nCANARYURLzz84\n")
	setTTYEcho = platform.SetTTYEcho
	bin := t.TempDir()
	logf := filepath.Join(bin, "argv.log")
	stub(t, bin, "stty", "printf '%s\\n' \"$*\" >> \""+logf+"\"\n")
	t.Setenv("PATH", bin)
	if code := fillSecrets(f.c, f.file); code != 0 {
		t.Fatalf("rc=%d err=%q", code, f.errb.String())
	}
	b, _ := os.ReadFile(logf)
	if string(b) != "-echo\necho\n-echo\necho\n-echo\necho\n" {
		t.Fatalf("stty argv log %q", b)
	}
	if !strings.Contains(f.secrets(), "CANARYPATzz83") {
		t.Fatal("value not written")
	}
}
