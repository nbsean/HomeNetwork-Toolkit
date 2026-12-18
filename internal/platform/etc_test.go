package platform

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEtcDirDefaultAndOverride(t *testing.T) {
	t.Setenv("HOMENET_ETC", "")
	if EtcDir() != "/etc/homenet" {
		t.Fatalf("default %q", EtcDir())
	}
	t.Setenv("HOMENET_ETC", "/x/y")
	if EtcDir() != "/x/y" {
		t.Fatal("override ignored")
	}
}

func TestReadRegularFileRejectsOversizeAndDirectory(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	os.WriteFile(p, []byte("12345"), 0o600)
	if b, err := ReadRegularFile(p, 5); err != nil || string(b) != "12345" {
		t.Fatalf("read: %v", err)
	}
	if _, err := ReadRegularFile(p, 4); err != ErrTooLarge {
		t.Fatalf("oversize: %v", err)
	}
	if _, err := ReadRegularFile(dir, 10); err != ErrNotRegular {
		t.Fatalf("directory: %v", err)
	}
	if _, err := ReadRegularFile(filepath.Join(dir, "absent"), 10); !os.IsNotExist(err) {
		t.Fatalf("missing: %v", err)
	}
}

func TestRegularSHA256(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy")
	if _, err := RegularSHA256(path, 20); !os.IsNotExist(err) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := RegularSHA256(dir, 20); err != ErrNotRegular {
		t.Fatalf("directory: %v", err)
	}
	for _, n := range []int{0, 1, 8192, 65537} {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte(i)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := RegularSHA256(path, n); err != nil || got != SHA256Hex(data) {
			t.Fatalf("size %d: wrong digest or error: %v", n, err)
		}
		if n > 0 {
			if got, err := RegularSHA256(path, n-1); got != "" || err != ErrTooLarge {
				t.Fatalf("oversize: %v", err)
			}
		}
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Skip(err)
	}
	if _, err := RegularSHA256(link, 65537); err != ErrNotRegular {
		t.Fatalf("symlink: %v", err)
	}
}

func TestWritePrivateFileAndEnsureDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "etc")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "a")
	if err := WritePrivateFile(p, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateFile(p, []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "v2" {
		t.Fatal("not replaced")
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(p)
		di, _ := os.Stat(dir)
		if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
			t.Fatalf("modes %v %v", fi.Mode(), di.Mode())
		}
	}
	if err := WritePrivateFile(filepath.Join(dir, "missing", "a"), nil); err == nil {
		t.Fatal("missing parent accepted")
	}
	if err := RemoveRegularFile(p); err != nil {
		t.Fatal(err)
	}
	if ok, err := RegularFileExists(p); ok || err != nil {
		t.Fatal("not removed")
	}
}

func TestEtcHelpersRejectSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("orig"), 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	if _, err := ReadRegularFile(link, 100); err != ErrNotRegular {
		t.Fatalf("read via link: %v", err)
	}
	if err := WritePrivateFile(link, []byte("x")); err != ErrNotRegular {
		t.Fatalf("write via link: %v", err)
	}
	if err := RemoveRegularFile(link); err != ErrNotRegular {
		t.Fatalf("remove via link: %v", err)
	}
	if ok, err := RegularFileExists(link); ok || err != ErrNotRegular {
		t.Fatal("exists must refuse a link")
	}
	ldir := filepath.Join(dir, "ldir")
	os.Symlink(dir, ldir)
	if err := EnsurePrivateDir(ldir); err != ErrNotRegular {
		t.Fatalf("dir link: %v", err)
	}
	if _, err := TryLockFileNoFollow(link); err == nil {
		t.Fatal("lock through a symlink must fail")
	}
	if b, _ := os.ReadFile(target); string(b) != "orig" {
		t.Fatal("symlink target modified")
	}
}

func TestTryLockFileNoFollowBusy(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("flock is linux-only")
	}
	p := filepath.Join(t.TempDir(), ".cfg.lock")
	a, err := TryLockFileNoFollow(p)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := TryLockFileNoFollow(p); err != ErrLocked {
		t.Fatalf("second lock: %v", err)
	}
}
