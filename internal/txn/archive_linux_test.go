//go:build linux

package txn

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

type member struct {
	name, link string
	typ        byte
	data       []byte
	size       int64 // header size override (0 = len(data))
}

// writeArchive builds a tar.gz with a correct .sha256 sidecar.
func writeArchive(t *testing.T, path string, ms []member) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, m := range ms {
		typ := m.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		size := int64(len(m.data))
		if m.size != 0 {
			size = m.size
		}
		if typ != tar.TypeReg {
			size = 0
		}
		tw.WriteHeader(&tar.Header{Name: m.name, Linkname: m.link, Typeflag: typ, Mode: 0o600, Size: size})
		if len(m.data) > 0 {
			tw.Write(m.data)
		}
	}
	tw.Close()
	gz.Close()
	f.Close()
	sidecar(t, path)
}

func sidecar(t *testing.T, path string) {
	b, _ := os.ReadFile(path)
	h := sha256.Sum256(b)
	os.WriteFile(path+".sha256", []byte(hex.EncodeToString(h[:])+"  "+filepath.Base(path)+"\n"), 0o600)
}

const snapName = "openclash-backup-20260101-000001-1-abcdef01.tar.gz"

// rejectsUnchanged asserts an explicit rollback of snap is refused and no
// live file / init call was touched.
func rejectsUnchanged(t *testing.T, b *box, snap, label string) {
	t.Helper()
	live, state := b.liveSHAs(), b.stateFiles()
	os.Remove(b.initLog)
	e, s := b.engine(true)
	defer e.Close()
	if code := e.Rollback(context.Background(), snap); code == 0 {
		t.Fatalf("%s: rollback accepted\n%s", label, s.text())
	}
	if b.liveSHAs() != live || isFile(b.initLog) {
		t.Fatalf("%s: live files changed or init called", label)
	}
	delete(state, ".homenet.lock")
	now := b.stateFiles()
	delete(now, ".homenet.lock")
	if !sameMap(state, now) {
		t.Fatalf("%s: backup dir changed", label)
	}
}

// Negative 3: rollback path and archive attacks.
func TestRollbackPathAndArchiveAttacks(t *testing.T) {
	b := newBox(t)
	ok := []member{{name: "etc/config/openclash", data: []byte("x")}}
	outside := filepath.Join(b.root, snapName)
	writeArchive(t, outside, ok)
	rejectsUnchanged(t, b, outside, "absolute path outside BACKUP_DIR")
	rejectsUnchanged(t, b, "../"+snapName, "dot-dot")
	rejectsUnchanged(t, b, filepath.Join(b.bdir, "..", snapName), "dot-dot absolute")

	real := filepath.Join(b.bdir, "openclash-backup-20260101-000009-1-abcdef09.tar.gz")
	writeArchive(t, real, ok)
	link := filepath.Join(b.bdir, snapName)
	os.Symlink(real, link)
	os.Symlink(real+".sha256", link+".sha256")
	rejectsUnchanged(t, b, snapName, "symlinked snapshot")
	os.Remove(link)
	os.Remove(link + ".sha256")

	bad := filepath.Join(b.bdir, "evil;name.tar.gz")
	writeArchive(t, bad, ok)
	rejectsUnchanged(t, b, "evil;name.tar.gz", "illegal name")

	cases := map[string][]member{
		"member traversal":  {{name: "etc/config/../../../tmp/pwn", data: []byte("x")}},
		"absolute member":   {{name: "/etc/config/openclash", data: []byte("x")}},
		"symlink escape":    {{name: "etc/openclash/esc", typ: tar.TypeSymlink, link: "/etc/shadow"}},
		"hardlink escape":   {{name: "etc/openclash/hl", typ: tar.TypeLink, link: "../../etc/shadow"}},
		"outside whitelist": {{name: "usr/bin/evil", data: []byte("x")}},
	}
	for label, ms := range cases {
		p := filepath.Join(b.bdir, snapName)
		writeArchive(t, p, ms)
		rejectsUnchanged(t, b, snapName, label)
	}

	p := filepath.Join(b.bdir, snapName)
	writeArchive(t, p, ok)
	os.WriteFile(p+".sha256", []byte(strings.Repeat("f", 64)+"  "+snapName+"\n"), 0o600)
	rejectsUnchanged(t, b, snapName, "sha256 mismatch")
}

// Negative 4: explicit missing snapshot never falls back even when a valid
// snapshot and last marker exist.
func TestExplicitMissingNeverFallsBackLive(t *testing.T) {
	b := newBox(t)
	e, s := b.engine(true)
	if code := e.Apply(context.Background()); code != 0 {
		t.Fatalf("seed apply: %s", s.text())
	}
	e.Close()
	rejectsUnchanged(t, b, "nonexistent-snap.tar.gz", "explicit missing")
}

// --- bomb limits (Governor ruling, option A) -------------------------------

func guardFile(t *testing.T, p string, maxBytes int64, maxMembers int) (policy.GuardStats, string) {
	t.Helper()
	want, _ := policy.ReadSidecarSHA(p + ".sha256")
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return policy.GuardStream(f, want, maxBytes, maxMembers)
}

func TestGuardZeroBombAbortsAtLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), snapName)
	writeArchive(t, p, []member{{name: "etc/openclash/zero", data: make([]byte, 80<<20)}})
	st, reason := guardFile(t, p, policy.MaxRestoreDecompressedBytes, policy.MaxRestoreMembers)
	if !strings.Contains(reason, "64 MiB") {
		t.Fatalf("zero bomb: %q", reason)
	}
	if st.Decompressed > policy.MaxRestoreDecompressedBytes+64<<10 {
		t.Fatalf("must abort at the limit, read %d bytes", st.Decompressed)
	}
}

// gunzipLen measures the real decompressed length of a .gz file.
func gunzipLen(t *testing.T, p string) int64 {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, gz)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestGuardExactLimitBoundary(t *testing.T) {
	d := t.TempDir()
	n := int64(1 << 20)
	p := filepath.Join(d, snapName)
	writeArchive(t, p, []member{{name: "etc/openclash/a", data: make([]byte, n)}})
	exact := gunzipLen(t, p)
	if _, reason := guardFile(t, p, exact, 10); reason != "" {
		t.Fatalf("exactly at limit must pass: %q", reason)
	}
	if _, reason := guardFile(t, p, exact-1, 10); !strings.Contains(reason, "MaxRestoreDecompressedBytes") {
		t.Fatalf("one byte over must fail: %q", reason)
	}
	if policy.MaxRestoreDecompressedBytes != 64<<20 || policy.MaxRestoreMembers != 4096 {
		t.Fatal("limits are fixed constants")
	}
}

func TestGuardMemberCount(t *testing.T) {
	d := t.TempDir()
	mk := func(n int) string {
		ms := make([]member, n)
		for i := range ms {
			ms[i] = member{name: "etc/openclash/d" + strings.Repeat("x", i%7) + "/" + itoa(i), typ: tar.TypeDir}
		}
		p := filepath.Join(d, itoa(n)+".tar.gz")
		writeArchive(t, p, ms)
		return p
	}
	if _, reason := guardFile(t, mk(4096), policy.MaxRestoreDecompressedBytes, policy.MaxRestoreMembers); reason != "" {
		t.Fatalf("4096 must pass: %q", reason)
	}
	if _, reason := guardFile(t, mk(4097), policy.MaxRestoreDecompressedBytes, policy.MaxRestoreMembers); !strings.Contains(reason, "4096") {
		t.Fatalf("4097 must fail: %q", reason)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestGuardCorruptAndTruncated(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, snapName)
	writeArchive(t, p, []member{{name: "etc/openclash/a", data: make([]byte, 100000)}})
	raw, _ := os.ReadFile(p)
	os.WriteFile(p, raw[:len(raw)/2], 0o600)
	sidecar(t, p)
	if _, reason := guardFile(t, p, policy.MaxRestoreDecompressedBytes, policy.MaxRestoreMembers); reason == "" {
		t.Fatal("truncated archive must be rejected")
	}
	// header size larger than the real data (lying header)
	var buf strings.Builder
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "etc/openclash/a", Typeflag: tar.TypeReg, Mode: 0o600, Size: 1 << 20})
	tw.Write([]byte("short"))
	gz.Close() // no tw.Close: stream ends mid-member
	os.WriteFile(p, []byte(buf.String()), 0o600)
	sidecar(t, p)
	if _, reason := guardFile(t, p, policy.MaxRestoreDecompressedBytes, policy.MaxRestoreMembers); reason == "" {
		t.Fatal("lying header size must be rejected")
	}
	os.WriteFile(p, []byte("not-a-gzip"), 0o600)
	sidecar(t, p)
	if _, reason := guardFile(t, p, policy.MaxRestoreDecompressedBytes, policy.MaxRestoreMembers); reason == "" {
		t.Fatal("corrupt gzip must be rejected")
	}
}

// Archive replaced after the sidecar was written (TOCTOU): guard rejects and
// live files stay unchanged.
func TestGuardReplacedArchiveRejected(t *testing.T) {
	b := newBox(t)
	p := filepath.Join(b.bdir, snapName)
	writeArchive(t, p, []member{{name: "etc/config/openclash", data: []byte("A")}})
	side, _ := os.ReadFile(p + ".sha256")
	writeArchive(t, p, []member{{name: "etc/config/openclash", data: []byte("B")}})
	os.WriteFile(p+".sha256", side, 0o600)
	rejectsUnchanged(t, b, snapName, "replaced archive")
}

// P2-1: the rollback entry gate rejects illegal names before any
// verification/restore (live files and BACKUP_DIR unchanged, no init call);
// each file exists so the rejection is the name gate, not "不存在".
func TestRollbackEntryNameGate(t *testing.T) {
	b := newBox(t)
	ok := []member{{name: "etc/config/openclash", data: []byte("x")}}
	for _, n := range []string{"foo.tar.gz", "openclash-backup-x.tar.gz\n", "-openclash-backup-x.tar.gz"} {
		writeArchive(t, filepath.Join(b.bdir, n), ok)
	}
	writeArchive(t, filepath.Join(b.root, "x"), ok)
	t.Chdir(b.bdir) // "../x" -> <root>/x
	for _, n := range []string{"foo.tar.gz", "../x", "openclash-backup-x.tar.gz\n", "-openclash-backup-x.tar.gz"} {
		rejectsUnchanged(t, b, n, "name gate "+strconv.Quote(n))
		e, s := b.engine(true)
		e.Rollback(context.Background(), n)
		e.Close()
		if !strings.Contains(s.text(), "显式指定的快照名称非法") || strings.Contains(s.text(), "正在执行安全快照恢复") {
			t.Fatalf("%q must be rejected at the entry gate:\n%s", n, s.text())
		}
		t.Logf("entry gate rejected %q", n)
	}
}

// P2-1: a legacy-format name passes the entry gate (and guardSnapshot no
// longer checks names) and reaches the archive/manifest verification.
func TestRollbackLegacyNamePassesEntryGate(t *testing.T) {
	b := newBox(t)
	legacy := "openclash-backup-20260101-000000.tar.gz"
	writeArchive(t, filepath.Join(b.bdir, legacy), []member{{name: "etc/config/openclash", data: []byte("x")}})
	if r := (&Engine{Env: b.env()}).guardSnapshot(filepath.Join(b.bdir, legacy)); r != "" {
		t.Fatalf("guardSnapshot must not reject on name: %q", r)
	}
	e, s := b.engine(true)
	defer e.Close()
	code := e.Rollback(context.Background(), legacy)
	t.Logf("legacy name rollback: exit %d\n%s", code, s.text())
	if strings.Contains(s.text(), "名称非法") {
		t.Fatalf("legacy name blocked by a name check:\n%s", s.text())
	}
	if !strings.Contains(s.text(), "[safe-restore]") && !strings.Contains(s.text(), "正在执行安全快照恢复") {
		t.Fatalf("legacy name must reach archive verification:\n%s", s.text())
	}
}
