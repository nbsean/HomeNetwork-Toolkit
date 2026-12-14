package platform

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivatePairRollback(t *testing.T) {
	for _, existing := range []bool{true, false} {
		for _, fail := range []int{1, 2, 0} {
			dir := t.TempDir()
			a, b := filepath.Join(dir, "secrets.yaml"), filepath.Join(dir, "intent.json")
			if existing {
				for _, p := range []string{a, b} {
					if err := os.WriteFile(p, []byte("original"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			count := 0
			injected := errors.New("simulated rename failure")
			err := writePrivatePair(a, []byte("updated"), b, []byte("updated"), func(src, dst string) error {
				count++
				if count == fail {
					if count == 2 {
						if raw, _ := os.ReadFile(a); string(raw) != "updated" {
							t.Fatal("first rename never happened")
						}
					}
					return injected
				}
				return os.Rename(src, dst)
			})
			if (fail == 0 && err != nil) || (fail != 0 && !errors.Is(err, injected)) {
				t.Fatalf("existing=%t fail=%d: %v", existing, fail, err)
			}
			n := 2
			for _, p := range []string{a, b} {
				raw, err := os.ReadFile(p)
				if fail != 0 && !existing {
					n = 0
					if !os.IsNotExist(err) {
						t.Fatal("unexpected new file")
					}
					continue
				}
				want := "updated"
				if fail != 0 {
					want = "original"
				}
				if err != nil || string(raw) != want {
					t.Fatalf("existing=%t fail=%d: incorrect file", existing, fail)
				}
				if fi, e := os.Stat(p); e != nil || fi.Mode().Perm() != 0600 {
					t.Fatal("unsafe mode")
				}
			}
			if files, e := os.ReadDir(dir); e != nil || len(files) != n {
				t.Fatal("staging file left behind")
			}
		}
	}
}

// Leave precisely the on-disk state a killed writer leaves after a rename.
// No fault-injection environment variable is present in shipping builds.
func interruptPair(t *testing.T, existing bool, after int) (string, [2]string) {
	t.Helper()
	dir := t.TempDir()
	paths := [2]string{filepath.Join(dir, "secrets.yaml"), filepath.Join(dir, "intent.json")}
	if existing {
		for _, p := range paths {
			if e := os.WriteFile(p, []byte("old"), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	stopped := errors.New("interrupted")
	func() {
		defer func() {
			if recover() != stopped {
				t.Fatal("did not stop at checkpoint")
			}
		}()
		n := 0
		_ = writePrivatePair(paths[0], []byte("new"), paths[1], []byte("new"), func(src, dst string) error {
			if after == 0 {
				panic(stopped)
			}
			if e := os.Rename(src, dst); e != nil {
				return e
			}
			n++
			if n == after {
				panic(stopped)
			}
			return nil
		})
	}()
	return dir, paths
}

func TestRecoveryInterruptions(t *testing.T) {
	for _, existing := range []bool{false, true} {
		for _, step := range []int{0, 1, 2, 3, 4} {
			dir, paths := interruptPair(t, existing, min(step, 2))
			journal := filepath.Join(dir, pairLive)
			if step == 3 { // second interruption while restoring the first file
				var err error
				if existing {
					err = os.Rename(filepath.Join(journal, "old0"), paths[0])
				} else {
					err = os.Remove(paths[0])
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if step == 4 {
				if e := os.Rename(journal, filepath.Join(dir, pairDone)); e != nil {
					t.Fatal(e)
				}
			}
			result, e := RecoverPair(dir)
			want := "restored"
			if step == 4 {
				want = "committed"
			}
			if e != nil || result != want || PairPending(dir) {
				t.Fatalf("existing=%t step=%d: %v %s", existing, step, e, result)
			}
			if next, e := RecoverPair(dir); e != nil || next != "" {
				t.Fatal("repeated recovery was not a no-op")
			}
			for _, p := range paths {
				raw, e := os.ReadFile(p)
				switch {
				case step == 4:
					if string(raw) != "new" {
						t.Fatal("lost commit")
					}
				case existing:
					if string(raw) != "old" {
						t.Fatal("partial recovery")
					}
				default:
					if !os.IsNotExist(e) {
						t.Fatal("initial file retained")
					}
				}
			}
		}
	}
}

func TestRecoveryRefusesCorruptEvidence(t *testing.T) {
	for _, leaf := range []string{"journal", "old1", "symlink", "unexpected"} {
		dir, paths := interruptPair(t, true, 2)
		p := filepath.Join(dir, pairLive, leaf)
		switch leaf {
		case "symlink":
			if err := os.Remove(paths[1]); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(paths[0], paths[1]); err != nil {
				t.Fatal(err)
			}
		default:
			if leaf == "unexpected" {
				p = paths[1]
			}
			if err := os.WriteFile(p, []byte("damaged"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := RecoverPair(dir); err == nil || !PairPending(dir) {
			t.Fatal("unsafe recovery")
		}
		if b, _ := os.ReadFile(paths[0]); string(b) != "new" {
			t.Fatal("changed a file before verifying both")
		}
	}
}
