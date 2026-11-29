//go:build linux

package txn

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEngineLockExclusiveIgnoresEnvBypass(t *testing.T) {
	t.Setenv("_HOMENET_LOCK_HELD", "1")
	bdir := t.TempDir()
	a, _ := newEngine(t, bdir)
	if !a.acquireLock() {
		t.Fatal("first lock")
	}
	defer a.Close()
	b, s := newEngine(t, bdir)
	if b.acquireLock() {
		t.Fatal("_HOMENET_LOCK_HELD=1 must not bypass the engine lock")
	}
	if !strings.Contains(s.text(), "已有另一个 homenet 事务正在运行（锁文件: "+filepath.Join(bdir, ".homenet.lock")+"）") {
		t.Fatal(s.text())
	}
	if b, _ := os.ReadFile(filepath.Join(bdir, ".homenet.lock")); len(b) != 0 {
		t.Fatal("lock file must not contain a PID")
	}
}

func TestEngineLockFailClosedWhenUncreatable(t *testing.T) {
	ro := filepath.Join(t.TempDir(), "file")
	os.WriteFile(ro, []byte("x"), 0o600)
	e, s := newEngine(t, filepath.Join(ro, "sub")) // parent is a file
	if e.acquireLock() {
		t.Fatal("must fail closed")
	}
	if !strings.Contains(s.text(), "[homenet][ERR] 无法创建备份目录") {
		t.Fatal(s.text())
	}
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, ".homenet.lock"), 0o700) // lock path is a dir
	e2, s2 := newEngine(t, d)
	if e2.acquireLock() || !strings.Contains(s2.text(), "无法获取统一事务锁") {
		t.Fatalf("directory lock path must fail closed: %s", s2.text())
	}
}

func TestEngineLockInteropWithBashFlock(t *testing.T) {
	if _, err := exec.LookPath("flock"); err != nil {
		t.Skip("flock binary missing on runner")
	}
	bdir := t.TempDir()
	lock := filepath.Join(bdir, ".homenet.lock")
	cmd := exec.Command("bash", "-c", `exec 9>>"$1"; flock -n 9 || exit 9; echo held; sleep 3`, "x", lock)
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := out.Read(buf); err != nil {
		t.Fatal(err)
	}
	t.Setenv("_HOMENET_LOCK_HELD", "1")
	e, _ := newEngine(t, bdir)
	if e.acquireLock() {
		t.Fatal("Go must see the bash flock as held")
	}
	cmd.Process.Kill()
	cmd.Wait()
	time.Sleep(50 * time.Millisecond)
	if !e.acquireLock() {
		t.Fatal("lock free after bash exits")
	}
	defer e.Close()
	if err := exec.Command("bash", "-c", `exec 9>>"$1"; flock -n 9`, "x", lock).Run(); err == nil {
		t.Fatal("bash flock -n must fail while Go holds the lock")
	}
}
