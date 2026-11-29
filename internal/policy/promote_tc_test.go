package policy

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// PR-G4 C2-c (2/3): Go successors of the staging-promote and dual-write
// fault cases (28-item table rows 8, 12, 15, 18B, 22, 27) and the E-3..E-5
// 安全收严差异 negatives. Fault seams are replaced only through the seam*
// helpers (t.Cleanup restore); nothing runs in parallel.

func seamOpenFile(t *testing.T, f func(name string, flag int, perm os.FileMode) error) {
	t.Helper()
	real := fsOpenFile
	fsOpenFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if err := f(name, flag, perm); err != nil {
			return nil, err
		}
		return real(name, flag, perm)
	}
	t.Cleanup(func() { fsOpenFile = real })
}

func seamWrite(t *testing.T, f func(fh *os.File, b []byte) error) {
	t.Helper()
	real := fsWrite
	fsWrite = func(fh *os.File, b []byte) (int, error) {
		if err := f(fh, b); err != nil {
			return 0, err
		}
		return real(fh, b)
	}
	t.Cleanup(func() { fsWrite = real })
}

func hasMarker(p string, markers ...string) bool {
	base := filepath.Base(p)
	for _, m := range markers {
		if strings.Contains(base, m) {
			return true
		}
	}
	return false
}

// #15 test_transaction_atomicity.py:474 (test_f01_f11_staging_promote_mid_
// failure_rolls_back_all_live_files): the 3rd .txnext rename fails -> rc 1,
// every live file back to OLD, zero .txnext/.txbak/.tmp leftovers.
func TestTC_StagingPromote_MidRenameFailRollsBackAll(t *testing.T) {
	b := newPromoteBox(t)
	before := b.liveState(t)
	n := 0
	seamRename(t, func(o, _ string) error {
		if hasMarker(o, ".txnext.") {
			n++
			if n == 3 {
				return errors.New("simulated mid-promote failure on 3rd file")
			}
		}
		return nil
	})
	res := b.promote()
	assertPromoteFailed(t, res, "原子发布代际产物失败（已回退已替换文件）: simulated mid-promote failure on 3rd file")
	b.assertUntouched(t, before)
}

// #18 segment B test_transaction_atomicity.py:768-791 (segment A is
// TestStagingPromote_DA_ChmodBeforeRenameFailRollsBack): the 2nd .txnext
// rename and every .txbak rollback rename fail -> rc 1, ROLLBACK_FAILED with
// the primary fault first, the .txbak.* copies preserved with OLD content.
func TestTC_StagingPromote_ChmodAndRollbackFailKeepTxbak(t *testing.T) {
	b := newPromoteBox(t)
	n := 0
	seamRename(t, func(o, _ string) error {
		switch {
		case hasMarker(o, ".txnext."):
			n++
			if n == 2 {
				return errors.New("simulated promote replace fail")
			}
		case hasMarker(o, ".txbak."):
			return errors.New("simulated promote rollback fail")
		}
		return nil
	})
	res := b.promote()
	assertPromoteFailed(t, res, "ROLLBACK_FAILED: 原子发布失败(simulated promote replace fail)")
	baks := b.leftovers(t, ".txbak.")
	if len(baks) == 0 {
		t.Fatal(".txbak.* copies must be preserved when the promote rollback fails")
	}
	for _, p := range baks {
		if raw, err := os.ReadFile(p); err != nil || !strings.HasPrefix(string(raw), "OLD_LIVE_") {
			t.Fatalf("preserved backup %s = %q (%v)", p, raw, err)
		}
	}
}

// #22 test_transaction_atomicity.py:1138 (test_p03_staging_promote_partial_
// rollback_preserves_all_original_txbak_backups): the 3rd .txnext rename and
// the 2nd .txbak.rb rename fail -> rc 1, exactly 2 rollback renames,
// ROLLBACK_FAILED, no .txbak.rb temp, and every live file keeps exactly one
// original .txbak copy whose digest equals the pre-promote live file.
func TestTC_StagingPromote_PartialRollbackKeepsAllTxbak(t *testing.T) {
	b := newPromoteBox(t)
	want := map[string]string{}
	for _, p := range []string{b.cfgT, b.landT, b.hrT} {
		sum, err := SHA256File(p)
		if err != nil {
			t.Fatal(err)
		}
		want[p] = sum
	}
	nx, rb := 0, 0
	seamRename(t, func(o, _ string) error {
		switch {
		case hasMarker(o, ".txnext."):
			nx++
			if nx == 3 {
				return errors.New("simulated 3rd promote replace fail")
			}
		case hasMarker(o, ".txbak.rb."):
			rb++
			if rb == 2 {
				return errors.New("simulated 2nd promote rollback fail")
			}
		}
		return nil
	})
	res := b.promote()
	if res.Code != 1 || rb != 2 || !strings.Contains(res.ErrText, "ROLLBACK_FAILED") {
		t.Fatalf("partial rollback = (%d, rb renames %d, %q)", res.Code, rb, res.ErrText)
	}
	for p, sum := range want {
		ents, err := os.ReadDir(filepath.Dir(p))
		if err != nil {
			t.Fatal(err)
		}
		var orig []string
		for _, e := range ents {
			n := e.Name()
			if strings.Contains(n, ".txbak.rb.") {
				t.Fatalf("rollback temp left behind: %s", n)
			}
			if strings.HasPrefix(n, filepath.Base(p)+".txbak.") {
				orig = append(orig, filepath.Join(filepath.Dir(p), n))
			}
		}
		if len(orig) != 1 {
			t.Fatalf("%s: original backups %v, want exactly 1", p, orig)
		}
		if got, err := SHA256File(orig[0]); err != nil || got != sum {
			t.Fatalf("%s backup digest %s (%v), want %s", p, got, err, sum)
		}
	}
}

// #27 test_transaction_atomicity.py:1587 (test_p03_staging_promote_prep_
// write_failure_cleans_txnext_and_txbak_with_0600_mode): a write fails
// part-way through the 2nd .txnext (segment A) and the 2nd .txbak (segment
// B). Every temp is created O_EXCL with 0600 (checked on the open fd), the
// promote fails, live content and modes are unchanged, zero temps remain.
func TestTC_StagingPromote_PrepWriteFailCleansTemps0600(t *testing.T) {
	for _, seg := range []struct{ marker, msg string }{
		{".txnext.", "simulated ENOSPC during .txnext. write"},
		{".txbak.", "simulated ENOSPC during .txbak. write"},
	} {
		t.Run(strings.Trim(seg.marker, "."), func(t *testing.T) {
			b := newPromoteBox(t)
			if runtime.GOOS != "windows" {
				for p, m := range map[string]os.FileMode{b.hrT: 0o644, b.landT: 0o600, b.cfgT: 0o640} {
					if err := os.Chmod(p, m); err != nil {
						t.Fatal(err)
					}
				}
			}
			before := b.liveState(t)
			seamOpenFile(t, func(name string, flag int, perm os.FileMode) error {
				if hasMarker(name, ".txnext.", ".txbak.") && !hasMarker(name, ".txbak.rb.") {
					if flag&os.O_EXCL == 0 || flag&os.O_CREATE == 0 || flag&os.O_WRONLY == 0 || perm != 0o600 {
						t.Errorf("%s opened with flag %#x perm %v, want O_WRONLY|O_CREATE|O_EXCL 0600", name, flag, perm)
					}
				}
				return nil
			})
			calls := 0
			seamWrite(t, func(fh *os.File, _ []byte) error {
				if !hasMarker(fh.Name(), seg.marker) {
					return nil
				}
				if st, err := fh.Stat(); runtime.GOOS != "windows" && (err != nil || st.Mode().Perm() != 0o600) {
					t.Errorf("%s fd mode %v (%v), want 0600", fh.Name(), st.Mode().Perm(), err)
				}
				calls++
				if calls == 2 {
					_, _ = fh.WriteString("PARTIAL")
					return errors.New(seg.msg)
				}
				return nil
			})
			assertPromoteFailed(t, b.promote(), seg.msg)
			if calls != 2 {
				t.Fatalf("expected the fault on the 2nd %s write, got %d writes", seg.marker, calls)
			}
			b.assertUntouched(t, before)
		})
	}
}
