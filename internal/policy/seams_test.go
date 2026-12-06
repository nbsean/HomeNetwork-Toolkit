package policy

import (
	"os"
	"testing"
)

// Filesystem fault seams for the snapshot / restore tests.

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
