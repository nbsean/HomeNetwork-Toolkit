//go:build linux

package task

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// T-C V2-5: the one-time secret travels only through an anonymous pipe that
// the runner sees as fd 4 (ExtraFiles[1]); fd 3 stays task.lock.

var secretCanary = "nzp_" + "PIPECANARY0010abcdefgh"

// TestSecretPipeFD4KeepsLockOnFD3: a stand-in runner records what it was
// given: fd 3 must be task.lock, fd 4 a pipe whose content hashes to the
// secret, argv ends in SecretArg; the task file never carries the secret
// and Start overwrites the caller's slice.
func TestSecretPipeFD4KeepsLockOnFD3(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(t.TempDir(), "out")
	exe := filepath.Join(t.TempDir(), "runner.sh")
	script := "#!/bin/sh\n{ echo \"argv=$*\"; echo \"fd3=$(readlink /proc/self/fd/3)\"; echo \"fd4=$(readlink /proc/self/fd/4)\";" +
		" echo \"sum=$(cat <&4 | sha256sum | cut -d' ' -f1)\"; } > '" + out + ".tmp'\nmv '" + out + ".tmp' '" + out + "'\n"
	if err := os.WriteFile(exe, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	secret := []byte(secretCanary)
	rec, err := Start(StartSpec{Dir: dir, Action: "vps_renew", Params: map[string]string{"vps_id": "7"}, Exe: exe, Env: os.Environ(), Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range secret {
		if c != 0 {
			t.Fatal("Start did not clear the secret")
		}
	}
	var b []byte
	for i := 0; i < 250; i++ {
		if b, err = os.ReadFile(out); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	got := string(b)
	sum := sha256.Sum256([]byte(secretCanary))
	for _, want := range []string{"argv=" + RunnerArg + " " + rec.TaskID + " " + SecretArg + "\n", "fd3=" + filepath.Join(dir, "task.lock") + "\n",
		"fd4=pipe:", "sum=" + hex.EncodeToString(sum[:]) + "\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("runner saw %q, missing %q", strings.ReplaceAll(got, secretCanary, "<secret>"), want)
		}
	}
	task, _ := os.ReadFile(recPath(dir, rec.TaskID))
	if strings.Contains(string(task), "PIPECANARY") || strings.Contains(got, "PIPECANARY") {
		t.Fatal("secret leaked into the task file or argv")
	}
}

// ownedFD hands ReadSecretFD (which wraps and closes the number it is
// given) a dup of f's fd, so f keeps sole ownership of its own number.
// Passing f.Fd() directly closed that number twice: once inside
// ReadSecretFD and again when f was closed or finalized by the GC, by
// which time the number could belong to a file another test had just
// opened (seen as "bad file descriptor" in TestQueuedStatusLatency).
func ownedFD(t *testing.T, f *os.File) uintptr {
	t.Helper()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return uintptr(fd)
}

func TestReadSecretFDRejectsNonPipeAndOversize(t *testing.T) {
	r, w, _ := os.Pipe()
	w.Write([]byte(secretCanary))
	w.Close()
	got, err := ReadSecretFD(ownedFD(t, r))
	if err != nil || string(got) != secretCanary {
		t.Fatalf("read %v", err)
	}
	f, _ := os.CreateTemp(t.TempDir(), "x")
	f.WriteString(secretCanary)
	f.Seek(0, 0)
	if _, err := ReadSecretFD(ownedFD(t, f)); err == nil {
		t.Fatal("regular file accepted as the secret fd")
	}
	r, w, _ = os.Pipe()
	w.Write([]byte(strings.Repeat("a", MaxSecretBytes+1)))
	w.Close()
	if _, err := ReadSecretFD(ownedFD(t, r)); err == nil {
		t.Fatal("oversize secret accepted")
	}
	if _, err := secretPipe(nil); err == nil {
		t.Fatal("empty secret accepted")
	}
}

func TestVPSDeployDeadlineNoWindDown(t *testing.T) {
	if d, ok := Deadline("vps_renew"); !ok || d != 300*time.Second {
		t.Fatalf("vps_deploy deadline %v %v", d, ok)
	}
	if _, w, ok := lookupLimits("vps_renew"); !ok || w != 0 {
		t.Fatalf("vps_deploy wind-down %v %v", w, ok)
	}
	if LockFD != 3 || SecretFD != 4 || SecretArg != "--pat-fd=4" {
		t.Fatal("fd layout")
	}
}
