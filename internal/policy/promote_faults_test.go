package policy

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// PR-G4 C2-b: negative tests for the five staging-promote failure paths the
// Go port used to swallow (blueprint part 2 C4-b, D-a..D-e). Each test
// replaces one fault seam (internal/policy/faults.go), restores it with
// t.Cleanup and never runs in parallel.

type promoteBox struct {
	stDir, secF               string
	cfgT, landT, hrT, linkT   string
	liveDirs                  []string
	wantCfg, wantLand, wantHR string
}

func newPromoteBox(t *testing.T) *promoteBox {
	t.Helper()
	tmp := t.TempDir()
	return newPromoteBoxIn(t, tmp)
}

func newPromoteBoxIn(t *testing.T, tmp string) *promoteBox {
	t.Helper()
	live := filepath.Join(tmp, "live")
	b := &promoteBox{
		stDir:   filepath.Join(tmp, ".staging"),
		secF:    filepath.Join(tmp, "secrets.yaml"),
		cfgT:    filepath.Join(live, "config", "OpenClash.yaml"),
		landT:   filepath.Join(live, "sec", "landing_nodes.yaml"),
		hrT:     filepath.Join(live, "sec", "high_risk_custom.yaml"),
		linkT:   filepath.Join(live, "rule", "high_risk_custom.yaml"),
		wantCfg: "OLD_LIVE_CFG", wantLand: "OLD_LIVE_LAND", wantHR: "OLD_LIVE_HR",
	}
	b.liveDirs = []string{filepath.Dir(b.cfgT), filepath.Dir(b.landT), filepath.Dir(b.linkT)}
	genID := "gen-20260101-000003-102-cafe1234"
	gdir := filepath.Join(b.stDir, "generations", genID)
	tplF := filepath.Join(tmp, "tpl.yaml")
	tbWrite(t, b.secF, "controller_secret: \"SynthSecret123456\"\n", 0o600)
	tbWrite(t, tplF, "mixed-port: 7890\n", 0o600)
	tbWrite(t, b.cfgT, b.wantCfg, 0o600)
	tbWrite(t, b.landT, b.wantLand, 0o600)
	tbWrite(t, b.hrT, b.wantHR, 0o600)
	if err := os.MkdirAll(filepath.Dir(b.linkT), 0o755); err != nil {
		t.Fatal(err)
	}
	tbWrite(t, filepath.Join(gdir, "OpenClash.yaml"), "NEW_CFG", 0o600)
	tbWrite(t, filepath.Join(gdir, "landing_nodes.yaml"), "proxies:\n  - name: \"NEW-Node\"\n", 0o600)
	tbWrite(t, filepath.Join(gdir, "high_risk_custom.yaml"), "NEW_HR", 0o600)
	if res := cmdStagingPublish(b.stDir, genID, b.secF, tplF, b.cfgT, b.landT, b.hrT, b.linkT); res.Code != 0 {
		t.Fatalf("staging-publish = (%d, %q)", res.Code, res.ErrText)
	}
	return b
}

func (b *promoteBox) promote() Result {
	return cmdStagingPromote(b.stDir, b.secF, b.cfgT, b.landT, b.hrT, b.linkT)
}

// liveState is content+mode of the three live files plus the rule link.
func (b *promoteBox) liveState(t *testing.T) string {
	t.Helper()
	var s []string
	for _, p := range []string{b.cfgT, b.landT, b.hrT} {
		raw, err := os.ReadFile(p)
		st, serr := os.Stat(p)
		if err != nil || serr != nil {
			t.Fatalf("live %s unreadable: %v %v", p, err, serr)
		}
		s = append(s, filepath.Base(p)+"="+string(raw)+"@"+st.Mode().Perm().String())
	}
	link, lerr := os.Readlink(b.linkT)
	s = append(s, "link="+link+"/"+boolStr(lerr == nil))
	return strings.Join(s, "|")
}

func boolStr(v bool) string {
	if v {
		return "present"
	}
	return "absent"
}

// leftovers lists every transaction temp/backup name in the live dirs.
func (b *promoteBox) leftovers(t *testing.T, markers ...string) []string {
	t.Helper()
	if len(markers) == 0 {
		markers = []string{".txnext.", ".txbak.", ".tmp."}
	}
	var out []string
	for _, d := range b.liveDirs {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			for _, m := range markers {
				if strings.Contains(e.Name(), m) {
					out = append(out, filepath.Join(d, e.Name()))
					break
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func (b *promoteBox) assertUntouched(t *testing.T, before string) {
	t.Helper()
	if got := b.liveState(t); got != before {
		t.Fatalf("live state changed:\n got %s\nwant %s", got, before)
	}
	if lo := b.leftovers(t); len(lo) != 0 {
		t.Fatalf("temp/backup files left behind: %v", lo)
	}
}

func seamChmod(t *testing.T, f func(path string, mode os.FileMode) error) {
	t.Helper()
	real := fsChmod
	fsChmod = func(p string, m os.FileMode) error {
		if err := f(p, m); err != nil {
			return err
		}
		return real(p, m)
	}
	t.Cleanup(func() { fsChmod = real })
}

func seamRename(t *testing.T, f func(oldp, newp string) error) {
	t.Helper()
	real := fsRename
	fsRename = func(o, n string) error {
		if err := f(o, n); err != nil {
			return err
		}
		return real(o, n)
	}
	t.Cleanup(func() { fsRename = real })
}

func seamSync(t *testing.T, f func(name string) error) {
	t.Helper()
	real := fsSync
	fsSync = func(fh *os.File) error {
		if err := f(fh.Name()); err != nil {
			return err
		}
		return real(fh)
	}
	t.Cleanup(func() { fsSync = real })
}

func assertPromoteFailed(t *testing.T, res Result, primary string) {
	t.Helper()
	if res.Code != 1 {
		t.Fatalf("promote must fail: (%d, %q)", res.Code, res.ErrText)
	}
	if !strings.Contains(res.ErrText, primary) {
		t.Fatalf("stderr must carry the primary fault %q: %q", primary, res.ErrText)
	}
}

// D-a (staging_promote.go publish loop): chmod of a .txnext before its
// rename used to be ignored and the file was still published. Covers #18
// segment A: the chmod before the 2nd rename fails -> the 1st published
// file is rolled back, nothing else changes, .txbak/.txnext are cleaned.
func TestStagingPromote_DA_ChmodBeforeRenameFailRollsBack(t *testing.T) {
	b := newPromoteBox(t)
	before := b.liveState(t)
	renamed := 0
	seamRename(t, func(o, _ string) error {
		if strings.Contains(filepath.Base(o), ".txnext.") {
			renamed++
		}
		return nil
	})
	seamChmod(t, func(p string, _ os.FileMode) error {
		if renamed >= 1 && strings.Contains(filepath.Base(p), ".txnext.") {
			return errors.New("simulated chmod fail before promote replace")
		}
		return nil
	})
	res := b.promote()
	assertPromoteFailed(t, res, "simulated chmod fail before promote replace")
	if strings.Contains(res.ErrText, "ROLLBACK_FAILED") {
		t.Fatalf("rollback must succeed: %q", res.ErrText)
	}
	if renamed != 1 {
		t.Fatalf("exactly one file should have been published before the fault, got %d", renamed)
	}
	b.assertUntouched(t, before)
}

// D-b (copyFileInto): fsync of the .txnext copy used to be ignored. Covers
// #28 part 1: fsync failure in preparation -> zero renames, live content
// and modes unchanged, zero temp files.
func TestStagingPromote_DB_TxnextFsyncFailNoRename(t *testing.T) {
	b := newPromoteBox(t)
	before := b.liveState(t)
	renames := 0
	seamRename(t, func(string, string) error { renames++; return nil })
	seamSync(t, func(name string) error {
		if strings.Contains(filepath.Base(name), ".txnext.") {
			return errors.New("simulated txnext fsync failure")
		}
		return nil
	})
	assertPromoteFailed(t, b.promote(), "simulated txnext fsync failure")
	if renames != 0 {
		t.Fatalf("fsync failure in preparation must not rename anything, got %d renames", renames)
	}
	b.assertUntouched(t, before)
}

// D-b (copyFileInto via captureLive): fsync of the .txbak undo copy used
// to be ignored. Covers #28 part 2.
func TestStagingPromote_DB_TxbakFsyncFailNoRename(t *testing.T) {
	b := newPromoteBox(t)
	before := b.liveState(t)
	renames := 0
	seamRename(t, func(string, string) error { renames++; return nil })
	seamSync(t, func(name string) error {
		if strings.Contains(filepath.Base(name), ".txbak.") {
			return errors.New("simulated txbak fsync failure")
		}
		return nil
	})
	assertPromoteFailed(t, b.promote(), "simulated txbak fsync failure")
	if renames != 0 {
		t.Fatalf("fsync failure in preparation must not rename anything, got %d renames", renames)
	}
	b.assertUntouched(t, before)
}

// D-c (captureLive): chmod 0600 of the .txbak undo copy used to be ignored.
func TestStagingPromote_DC_TxbakChmodFailAborts(t *testing.T) {
	b := newPromoteBox(t)
	before := b.liveState(t)
	renames := 0
	seamRename(t, func(string, string) error { renames++; return nil })
	seamChmod(t, func(p string, _ os.FileMode) error {
		if strings.Contains(filepath.Base(p), ".txbak.") {
			return errors.New("simulated txbak chmod failure")
		}
		return nil
	})
	assertPromoteFailed(t, b.promote(), "simulated txbak chmod failure")
	if renames != 0 {
		t.Fatalf("txbak chmod failure must abort before any rename, got %d", renames)
	}
	b.assertUntouched(t, before)
}

// D-d (promoteTxn.run): chmod 0700 of the secrets dir used to be ignored.
func TestStagingPromote_DD_SecDirChmodFailAborts(t *testing.T) {
	b := newPromoteBox(t)
	before := b.liveState(t)
	secDir := filepath.Dir(b.landT)
	renames := 0
	seamRename(t, func(string, string) error { renames++; return nil })
	seamChmod(t, func(p string, _ os.FileMode) error {
		if p == secDir {
			return errors.New("simulated sec dir chmod failure")
		}
		return nil
	})
	assertPromoteFailed(t, b.promote(), "simulated sec dir chmod failure")
	if renames != 0 {
		t.Fatalf("sec dir chmod failure must abort before any rename, got %d", renames)
	}
	b.assertUntouched(t, before)
}

// D-e (atomicRestoreFromBackup): chmod of the rollback temp used to be
// ignored, so a rollback could publish a file with the wrong mode and
// report success. Now the rollback step fails: ROLLBACK_FAILED, the
// primary fault is still reported first, .txbak copies are preserved and
// no .txbak.rb temp is left.
func TestStagingPromote_DE_RollbackChmodFailPreservesTxbak(t *testing.T) {
	b := newPromoteBox(t)
	n := 0
	seamRename(t, func(o, _ string) error {
		if strings.Contains(filepath.Base(o), ".txnext.") {
			n++
			if n == 2 {
				return errors.New("simulated promote replace fail")
			}
		}
		return nil
	})
	seamChmod(t, func(p string, _ os.FileMode) error {
		if strings.Contains(filepath.Base(p), ".txbak.rb.") {
			return errors.New("simulated rollback chmod failure")
		}
		return nil
	})
	res := b.promote()
	assertPromoteFailed(t, res, "ROLLBACK_FAILED: 原子发布失败(simulated promote replace fail)")
	if !strings.Contains(res.ErrText, "simulated rollback chmod failure") {
		t.Fatalf("rollback failure detail missing: %q", res.ErrText)
	}
	if lo := b.leftovers(t, ".txbak.rb.", ".txnext."); len(lo) != 0 {
		t.Fatalf("rollback/staging temps left behind: %v", lo)
	}
	baks := b.leftovers(t, ".txbak.")
	if len(baks) == 0 {
		t.Fatal(".txbak.* copies must be preserved when the rollback fails")
	}
	for _, p := range baks {
		raw, err := os.ReadFile(p)
		if err != nil || !strings.HasPrefix(string(raw), "OLD_LIVE_") {
			t.Fatalf("preserved backup %s = %q, %v", p, raw, err)
		}
	}
}

// D-e on the safe-restore side shares atomicRestoreFromBackup: covered by
// the C2-c restore rollback tests.

func runNormalPromote(t *testing.T, b *promoteBox) {
	t.Helper()
	if res := b.promote(); res.Code != 0 {
		t.Fatalf("normal promote = (%d, %q)", res.Code, res.ErrText)
	}
	for p, want := range map[string]string{b.cfgT: "NEW_CFG", b.hrT: "NEW_HR"} {
		raw, err := os.ReadFile(p)
		if err != nil || string(raw) != want {
			t.Fatalf("%s = %q, %v", p, raw, err)
		}
	}
	if lo := b.leftovers(t); len(lo) != 0 {
		t.Fatalf("temp/backup files left behind: %v", lo)
	}
}
