package platform

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// v4 configuration directory helpers. Every helper refuses a symlink or any
// non-regular file at the final path (Lstat), so a planted link can never
// redirect a read or a write. Nothing on the v3 code paths uses them.

// ErrNotRegular reports a symlink, directory or device where a regular file
// (or a real directory, for EnsurePrivateDir) was required.
var ErrNotRegular = errors.New("path is not a regular file")

// ErrTooLarge reports a file above the caller's byte ceiling.
var ErrTooLarge = errors.New("file exceeds size limit")

// EtcDir is $HOMENET_ETC, else /etc/homenet.
func EtcDir() string { return envOr("HOMENET_ETC", "/etc/homenet") }

// ReadRegularFile reads at most max bytes of a regular file without following
// a final symlink. A missing file returns an error satisfying os.IsNotExist.
func ReadRegularFile(path string, max int) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, ErrTooLarge
	}
	return b, nil
}

// EnsurePrivateDir creates dir (0700) when missing and rejects a symlink or
// non-directory at that path.
func EnsurePrivateDir(dir string) error {
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return ErrNotRegular
	}
	return os.Chmod(dir, 0o700)
}

// WritePrivateFile atomically replaces path (tmp -> fsync -> rename -> dir
// fsync, mode 0600). An existing non-regular target or a non-directory
// parent is refused before anything is written.
func WritePrivateFile(path string, data []byte) error {
	if _, err := RegularFileExists(path); err != nil {
		return err
	}
	fi, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return ErrNotRegular
	}
	return WriteFileAtomic(path, data, 0o600)
}

// RegularFileExists reports whether path exists, and refuses a non-regular
// entry (false, ErrNotRegular).
func RegularFileExists(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, ErrNotRegular
	}
	return true, nil
}

// RemoveRegularFile deletes a regular file (never a symlink target).
func RemoveRegularFile(path string) error {
	if _, err := RegularFileExists(path); err != nil {
		return err
	}
	return os.Remove(path)
}
