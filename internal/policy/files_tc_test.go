package policy

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// PR-G4 C2-c (2/3), files side: 28-item table rows 8 and 12 and the E-3,
// E-4, E-5 安全收严差异 negatives (files.go). Rows 8 and 12 are asserted with
// the Go behaviour (E-4: temps are fsynced; E-5: a failed rollback keeps the
// .txbak copy). Seams via seam* helpers (t.Cleanup), no t.Parallel.

const tcAnyTLSSecrets = `controller_secret: "SynthCtrlSecret1234567890"
controller_bind: "127.0.0.1:9090"
proxy_bind: "127.0.0.1"
subscriptions:
  primary: "https://primary.example.invalid/sub"
vps_nodes:
  - name: "AT-SEC"
    region: "AP"
    type: anytls
    server: "at-sec.example.invalid"
    port: "8443"
    password: "Umask022Exclusive0600!Pass"
    sni: "www.apple.com"
`

type renderBox struct {
	dir, sec, badSec, land, cfg, exp string
	pre                              map[string]string
}

func newRenderBox(t *testing.T) *renderBox {
	t.Helper()
	tmp := t.TempDir()
	b := &renderBox{dir: filepath.Join(tmp, "out"), sec: filepath.Join(tmp, "secrets.yaml"), badSec: filepath.Join(tmp, "bad_secrets.yaml")}
	tbWrite(t, b.sec, tcAnyTLSSecrets, 0o600)
	tbWrite(t, b.badSec, strings.Replace(tcAnyTLSSecrets, "Umask022Exclusive0600!Pass", "<INPUT_ANYTLS_PASS>", 1), 0o600)
	b.land, b.cfg, b.exp = filepath.Join(b.dir, "landing_nodes.yaml"), filepath.Join(b.dir, "rendered.yaml"), filepath.Join(b.dir, "exported.yaml")
	b.pre = map[string]string{b.land: "# PRE_LANDING_BYTES\n", b.cfg: "# PRE_CONFIG_BYTES\n", b.exp: "# PRE_EXPORT_BYTES\n"}
	b.resetPre(t)
	return b
}

func (b *renderBox) resetPre(t *testing.T) {
	t.Helper()
	for p, body := range b.pre {
		tbWrite(t, p, body, 0o600)
	}
}

func (b *renderBox) render(t *testing.T, sec string) Result {
	t.Helper()
	return cmdRender(sec, tbMainTemplate(t), b.land, b.cfg, false)
}

func (b *renderBox) assertOnlyOutputs(t *testing.T) {
	t.Helper()
	ents, err := os.ReadDir(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "exported.yaml,landing_nodes.yaml,rendered.yaml" {
		t.Fatalf("output dir must hold only the 3 outputs, got %v", names)
	}
}

func (b *renderBox) assertPre(t *testing.T) {
	t.Helper()
	for p, want := range b.pre {
		if raw, err := os.ReadFile(p); err != nil || string(raw) != want {
			t.Fatalf("%s = %q (%v), want original bytes %q", p, raw, err, want)
		}
	}
}

// #8 test_anytls_support.py:532 (test_render_and_export_create_temp_and_
// backup_exclusively_0600_under_umask_022), permission part: render creates
// exactly 3 files in the output dir (2 temps + 1 backup) and export-full 1,
// each O_WRONLY|O_CREATE|O_EXCL with perm 0600 and an fd mode of 0600 under
// the process umask; final outputs are 0600 and only the 3 outputs remain.
func TestTC_RenderExportTempFilesExclusive0600(t *testing.T) {
	b := newRenderBox(t)
	var created []string
	seamOpenFile(t, func(name string, flag int, perm os.FileMode) error {
		if filepath.Dir(name) == b.dir {
			if flag&os.O_EXCL == 0 || flag&os.O_CREATE == 0 || flag&os.O_WRONLY == 0 || perm != 0o600 {
				t.Errorf("%s opened with flag %#x perm %v", name, flag, perm)
			}
			created = append(created, name)
		}
		return nil
	})
	seamSync(t, func(name string) error {
		if filepath.Dir(name) == b.dir && runtime.GOOS != "windows" {
			if st, err := os.Lstat(name); err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("%s mode before rename = %v (%v), want 0600", name, st.Mode().Perm(), err)
			}
		}
		return nil
	})
	if res := b.render(t, b.sec); res.Code != 0 {
		t.Fatalf("render = (%d, %q)", res.Code, res.ErrText)
	}
	if len(created) != 3 {
		t.Fatalf("render must create 2 temps + 1 backup exclusively, got %v", created)
	}
	created = nil
	if res := cmdExportFull(b.sec, tbMainTemplate(t), b.exp, "", false); res.Code != 0 {
		t.Fatalf("export-full = (%d, %q)", res.Code, res.ErrText)
	}
	if len(created) != 1 {
		t.Fatalf("export-full must create 1 temp exclusively, got %v", created)
	}
	b.assertOnlyOutputs(t)
	if runtime.GOOS != "windows" {
		for _, p := range []string{b.land, b.cfg, b.exp} {
			if m := modeOf(t, p); m != 0o600 {
				t.Fatalf("%s mode %v, want 0600", p, m)
			}
		}
	}
}

// #8 failure part (Go behaviour, E-4/E-5 rows): the 2nd rename of render's
// dual write fails -> rc 1 with the error, the 1st output rolled back, temps
// and backup cleaned; invalid secrets then fail render and export-full and
// every original byte is preserved.
func TestTC_AtomicDualWrite_SecondRenameFailsRollsBack(t *testing.T) {
	b := newRenderBox(t)
	n := 0
	seamRename(t, func(string, string) error {
		n++
		if n == 2 {
			return errors.New("simulated 2nd replace error")
		}
		return nil
	})
	if res := b.render(t, b.sec); res.Code != 1 || !strings.Contains(res.ErrText, "simulated 2nd replace error") {
		t.Fatalf("render with 2nd rename failure = (%d, %q)", res.Code, res.ErrText)
	}
	b.assertPre(t)
	b.assertOnlyOutputs(t)
	if res := b.render(t, b.badSec); res.Code == 0 {
		t.Fatal("render with invalid secrets must fail")
	}
	if res := cmdExportFull(b.badSec, tbMainTemplate(t), b.exp, "", false); res.Code == 0 {
		t.Fatal("export-full with invalid secrets must fail")
	}
	b.assertPre(t)
	b.assertOnlyOutputs(t)
}

func dualWriteBox(t *testing.T) (dir, fa, fb string) {
	t.Helper()
	dir = t.TempDir()
	fa, fb = filepath.Join(dir, "a.yaml"), filepath.Join(dir, "b.yaml")
	tbWrite(t, fa, "OLD_A", 0o600)
	tbWrite(t, fb, "OLD_B", 0o600)
	return dir, fa, fb
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// #12 test_p1_runtime.py:82 (test_dual_file_atomic_rollback_on_second_replace_
// error), Go behaviour (files.go AtomicDualWrite, E-5 row): the 2nd rename
// fails -> the error is returned, a.yaml is OLD_A again, b.yaml OLD_B, and
// (additionally) no temp or backup file remains.
func TestTC_AtomicDualWrite_SecondRenameFailureRestoresFirst(t *testing.T) {
	dir, fa, fb := dualWriteBox(t)
	n := 0
	seamRename(t, func(string, string) error {
		n++
		if n == 2 {
			return errors.New("simulated disk full on second replace")
		}
		return nil
	})
	if err := AtomicDualWrite(fa, "NEW_A", fb, "NEW_B"); err == nil || err.Error() != "simulated disk full on second replace" {
		t.Fatalf("AtomicDualWrite err = %v", err)
	}
	for p, want := range map[string]string{fa: "OLD_A", fb: "OLD_B"} {
		if raw, err := os.ReadFile(p); err != nil || string(raw) != want {
			t.Fatalf("%s = %q (%v), want %q", p, raw, err, want)
		}
	}
	if got := dirNames(t, dir); strings.Join(got, ",") != "a.yaml,b.yaml" {
		t.Fatalf("temps/backups left behind: %v", got)
	}
}

// E-3 安全收严差异 (files.go AtomicWriteText via WritePrivateTempText; ref
// secrets-engine.py:1858-1861 ignores the fsync error): tx-state write with
// a failing fsync -> rc 1 with the error, the existing state file unchanged,
// no .tx-state.json.tmp.* left.
func TestTC_AtomicWriteText_E3_FsyncFailKeepsTarget(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "tx-state.json")
	tbWrite(t, state, "{\"phase\": \"OLD\"}\n", 0o600)
	failSyncOn(t, ".tx-state.json.tmp.", "simulated ENOSPC on tx-state fsync")
	res := cmdTxWriteState(state, "snap.tar.gz", "gen-1", "SYNC", "note")
	if res.Code != 1 || !strings.Contains(res.ErrText, "simulated ENOSPC on tx-state fsync") {
		t.Fatalf("tx-write-state = (%d, %q)", res.Code, res.ErrText)
	}
	if raw, err := os.ReadFile(state); err != nil || string(raw) != "{\"phase\": \"OLD\"}\n" {
		t.Fatalf("state file changed: %q (%v)", raw, err)
	}
	if got := dirNames(t, dir); strings.Join(got, ",") != "tx-state.json" {
		t.Fatalf("temps left behind: %v", got)
	}
}

// E-4 安全收严差异 (files.go WritePrivateTempText :73 and copyToPrivateTemp
// :104; ref :789-808, :811-830 never fsync): render whose temp (segment tmp)
// or backup copy (segment txbak) fails to fsync -> rc 1 with the error, zero
// renames, outputs byte-for-byte unchanged, only the 3 outputs remain.
func TestTC_RenderDualWrite_E4_TempFsyncFailKeepsOutputs(t *testing.T) {
	for _, seg := range []string{".tmp.", ".txbak."} {
		t.Run(strings.Trim(seg, "."), func(t *testing.T) {
			b := newRenderBox(t)
			renames := 0
			seamRename(t, func(string, string) error { renames++; return nil })
			failSyncOn(t, seg, "simulated ENOSPC on "+seg+" fsync")
			if res := b.render(t, b.sec); res.Code != 1 || !strings.Contains(res.ErrText, "simulated ENOSPC on "+seg+" fsync") {
				t.Fatalf("render = (%d, %q)", res.Code, res.ErrText)
			}
			if renames != 0 {
				t.Fatalf("fsync failure must abort before any rename, got %d", renames)
			}
			b.assertPre(t)
			b.assertOnlyOutputs(t)
		})
	}
}

// E-5 安全收严差异 (files.go AtomicDualWrite :150-157; ref :850-856 raises the
// rollback error and its finally deletes the .txbak copy): the 2nd rename
// and the rollback rename both fail -> the ORIGINAL error is returned and
// the .txbak copy of a.yaml is kept intact (OLD_A) for manual recovery;
// b.yaml unchanged, the .tmp temps removed.
func TestTC_AtomicDualWrite_E5_RollbackFailKeepsTxbak(t *testing.T) {
	dir, fa, fb := dualWriteBox(t)
	n := 0
	seamRename(t, func(o, _ string) error {
		n++
		switch {
		case hasMarker(o, ".txbak."):
			return errors.New("simulated rollback rename failure")
		case n == 2:
			return errors.New("simulated 2nd replace error")
		}
		return nil
	})
	if err := AtomicDualWrite(fa, "NEW_A", fb, "NEW_B"); err == nil || err.Error() != "simulated 2nd replace error" {
		t.Fatalf("AtomicDualWrite must return the original error, got %v", err)
	}
	if raw, err := os.ReadFile(fb); err != nil || string(raw) != "OLD_B" {
		t.Fatalf("b.yaml = %q (%v)", raw, err)
	}
	var baks []string
	for _, name := range dirNames(t, dir) {
		if strings.Contains(name, ".tmp.") {
			t.Fatalf("temp left behind: %s", name)
		}
		if strings.HasPrefix(name, ".a.yaml.txbak.") {
			baks = append(baks, filepath.Join(dir, name))
		}
	}
	if len(baks) != 1 {
		t.Fatalf("exactly one .txbak copy must be kept, got %v", baks)
	}
	if raw, err := os.ReadFile(baks[0]); err != nil || string(raw) != "OLD_A" {
		t.Fatalf("kept backup %s = %q (%v), want OLD_A", baks[0], raw, err)
	}
}
