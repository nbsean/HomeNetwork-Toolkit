package policy

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// PR-G4 C5 (ruling C4-a.2): safe-restore (and therefore the retained
// `__engine safe-restore`) applies the native restore limits: decompressed
// bytes <= MaxRestoreDecompressedBytes, members <= MaxRestoreMembers. These
// close the bash-era decompression-bomb gap; they are fixed constants.

// writeBombArchive writes a valid tar.gz whose regular member decompresses
// to size zero bytes, plus a correct sidecar.
func writeBombArchive(t *testing.T, path string, name string, size int64) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: size}); err != nil {
		t.Fatal(err)
	}
	zero := make([]byte, 1<<20)
	for left := size; left > 0; {
		n := int64(len(zero))
		if left < n {
			n = left
		}
		if _, err := tw.Write(zero[:n]); err != nil {
			t.Fatal(err)
		}
		left -= n
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	writeSHAFile(t, path)
}

func TestSafeRestoreLimitConstantsFixed(t *testing.T) {
	if MaxRestoreDecompressedBytes != 64<<20 || MaxRestoreMembers != 4096 {
		t.Fatalf("limits changed: %d / %d", MaxRestoreDecompressedBytes, MaxRestoreMembers)
	}
}

func TestSafeRestoreRejectsDecompressionBomb(t *testing.T) {
	dir := t.TempDir()
	bdir := filepath.Join(dir, "backups")
	root := filepath.Join(dir, "root")
	for _, d := range []string{bdir, root} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	arch := filepath.Join(bdir, "openclash-backup-bomb.tar.gz")
	writeBombArchive(t, arch, "etc/openclash/zero.yaml", MaxRestoreDecompressedBytes+(1<<20))
	for _, dry := range []bool{true, false} {
		res := cmdSafeRestore(bdir, arch, root, dry, false)
		if res.Code == 0 {
			t.Fatalf("dry=%v: bomb accepted: %q", dry, res.ErrText)
		}
		if !strings.Contains(res.ErrText, "[safe-restore][ERR]") || !strings.Contains(res.ErrText, "MaxRestoreDecompressedBytes") {
			t.Fatalf("dry=%v: stderr = %q", dry, res.ErrText)
		}
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 0 {
		t.Fatalf("restore root modified: %v", entries)
	}
}

func TestSafeRestoreRejectsTooManyMembers(t *testing.T) {
	dir := t.TempDir()
	bdir := filepath.Join(dir, "backups")
	root := filepath.Join(dir, "root")
	for _, d := range []string{bdir, root} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	mk := func(n int) string {
		specs := make([]tarSpec, n)
		for i := range specs {
			specs[i] = tarSpec{name: "etc/openclash/d" + strconv.Itoa(i), typ: tar.TypeDir, mode: 0o700}
		}
		p := filepath.Join(bdir, "openclash-backup-m"+strconv.Itoa(n)+".tar.gz")
		writeTarGz(t, p, specs)
		writeSHAFile(t, p)
		return p
	}
	over := cmdSafeRestore(bdir, mk(MaxRestoreMembers+1), root, true, false)
	if over.Code == 0 || !strings.Contains(over.ErrText, "MaxRestoreMembers") {
		t.Fatalf("4097 members: (%d, %q)", over.Code, over.ErrText)
	}
	at := cmdSafeRestore(bdir, mk(MaxRestoreMembers), root, true, false)
	if strings.Contains(at.ErrText, "MaxRestoreMembers") {
		t.Fatalf("4096 members must not hit the member limit: %q", at.ErrText)
	}
}
