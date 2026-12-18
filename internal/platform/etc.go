package platform

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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
func EtcDir() string { return EnvOr("HOMENET_ETC", "/etc/homenet") }

// ReadRegularFile reads at most max bytes of a regular file without following
// a final symlink. A missing file returns an error satisfying os.IsNotExist.
func ReadRegularFile(path string, max int) ([]byte, error) {
	b, _, err := ReadRegularFileInfo(path, max)
	return b, err
}

// ReadRegularFileInfo is ReadRegularFile plus the fstat FileInfo of the
// descriptor the bytes were read from (no second, racy stat by path).
func ReadRegularFileInfo(path string, max int) ([]byte, os.FileInfo, error) {
	f, st, err := openRegular(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > max {
		return nil, nil, ErrTooLarge
	}
	return b, st, nil
}

func openRegular(path string) (*os.File, os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, ErrNotRegular
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, nil, ErrNotRegular
	}
	return f, st, nil
}

// RegularSHA256 checks the same file and size bounds as ReadRegularFile.
// A busy router need not keep a second copy of a large policy in memory.
func RegularSHA256(path string, max int) (string, error) {
	f, st, err := openRegular(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if st.Size() > int64(max) {
		return "", ErrTooLarge
	}
	h := sha256.New()
	n, err := io.CopyBuffer(h, io.LimitReader(f, int64(max)+1), make([]byte, 8192))
	if err != nil {
		return "", err
	}
	if n > int64(max) {
		return "", ErrTooLarge
	}
	if n != st.Size() {
		return "", io.ErrUnexpectedEOF
	}
	return hex.EncodeToString(h.Sum(nil)), nil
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
	if fi.Mode() == os.ModeDir|0700 {
		return nil
	}
	return os.Chmod(dir, 0o700)
}

// MatchesPrivateFile checks the actual bytes with bounded scratch space.
func MatchesPrivateFile(path string, data []byte) bool {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() {
		return false
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode() != 0600 || fi.Size() != int64(len(data)) || !privateOwner(fi) {
		return false
	}
	f, err := openNoFollow(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !SameRevision(fi, st) {
		return false
	}
	var buf [16384]byte
	for len(data) > 0 {
		n := min(len(buf), len(data))
		if _, err := io.ReadFull(f, buf[:n]); err != nil || !bytes.Equal(buf[:n], data[:n]) {
			return false
		}
		data = data[n:]
	}
	end, err := os.Lstat(path)
	return err == nil && SameRevision(fi, end)
}

func WritePrivateIfChanged(path string, data []byte) error {
	if MatchesPrivateFile(path, data) {
		return nil
	}
	return WritePrivateFile(path, data)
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
