// SPDX-License-Identifier: GPL-3.0-or-later

package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// All transitions are under .cfg.lock. The directory name is the commit
// record. Only .cfg-txn requires undo. A crash in staging or cleanup must
// never cause an incomplete backup to be used.
const (
	pairStage = ".cfg-stage"
	pairLive  = ".cfg-txn"
	pairDone  = ".cfg-done"
)

var ErrPair = errors.New("configuration recovery required")

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// SHA256Hex returns the complete lowercase digest of an in-memory value.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func fileDigest(path string) (string, error) {
	b, e := ReadRegularFile(path, 256<<10)
	if os.IsNotExist(e) {
		return "-", nil
	}
	if e != nil {
		return "", e
	}
	return SHA256Hex(b), nil
}

// Never interpret a journal field as an arbitrary filesystem path.
func companion(dir, name string) string {
	if name == "intent.json" {
		return filepath.Join(dir, name)
	}
	const prefix = "export/inbound-"
	const suffix = ".client.json"
	ref := strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix)
	if name != prefix+ref+suffix || len(ref) == 0 || len(ref) > 32 || ref[0] < 'a' || ref[0] > 'z' {
		return ""
	}
	for _, c := range ref {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return ""
		}
	}
	root := filepath.Join(dir, "export")
	if fi, err := os.Lstat(root); err != nil || !fi.IsDir() {
		return ""
	}
	return filepath.Join(dir, name)
}

func realDir(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil || !fi.IsDir() {
		return false, ErrPair
	}
	return true, nil
}

// Only unlink known leaves. Unknown entries and links fail closed.
func clearPair(path string) error {
	ok, e := realDir(path)
	if !ok {
		return e
	}
	for _, f := range []string{"old0", "old1", "new0", "new1", "journal"} {
		if e := RemoveRegularFile(filepath.Join(path, f)); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	return os.Remove(path)
}

func PairPending(dir string) bool {
	for _, name := range []string{pairLive, pairStage, pairDone} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

// RecoverPair is idempotent, including a second crash between the two
// restores. Validate both destinations and every still-needed backup first.
func RecoverPair(dir string) (string, error) {
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return "", ErrPair
	}
	live := filepath.Join(dir, pairLive)
	active, e := realDir(live)
	if e != nil {
		return "", e
	}
	result := ""
	for _, name := range []string{pairStage, pairDone} {
		path := filepath.Join(dir, name)
		ok, err := realDir(path)
		if err != nil || ok && (active || result != "") {
			return "", ErrPair
		}
		if ok {
			result = name
		}
	}
	if !active {
		if result == "" {
			return "", nil
		}
		if e := clearPair(filepath.Join(dir, result)); e != nil {
			return "", e
		}
		if result == pairDone {
			return "committed", syncDir(dir)
		}
		return "discarded", syncDir(dir)
	}
	raw, err := ReadRegularFile(filepath.Join(live, "journal"), 1024)
	if err != nil {
		return "", ErrPair
	}
	sum, body, ok := strings.Cut(string(raw), "\n")
	v := strings.Split(body, "\n")
	if !ok || SHA256Hex([]byte(body)) != sum || len(v) != 6 || v[0] != "1" {
		return "", ErrPair
	}
	paths := [2]string{filepath.Join(dir, "secrets.yaml"), companion(dir, v[1])}
	if paths[1] == "" {
		return "", ErrPair
	}
	var restore [2]bool
	for i, name := range []string{"old0", "old1"} {
		now, e := fileDigest(paths[i])
		if e != nil {
			return "", ErrPair
		}
		if now == v[2+i] {
			continue
		}
		if now != v[4+i] {
			return "", ErrPair
		}
		old, e := fileDigest(filepath.Join(live, name))
		if e != nil || old != v[2+i] {
			return "", ErrPair
		}
		restore[i] = true
	}
	for i, name := range []string{"old0", "old1"} {
		if !restore[i] {
			continue
		}
		if v[2+i] == "-" {
			err = os.Remove(paths[i])
		} else {
			err = os.Rename(filepath.Join(live, name), paths[i])
		}
		if err != nil {
			return "", err
		}
		if err = syncDir(filepath.Dir(paths[i])); err != nil {
			return "", err
		}
	}
	// A second recovery sees either the intact undo record or harmless debris.
	if err = finishPair(dir, paths[1], pairStage); err != nil {
		return "", err
	}
	return "restored", nil
}

func finishPair(dir, second, to string) error {
	live := filepath.Join(dir, pairLive)
	if syncDir(live) != nil || syncDir(dir) != nil || (filepath.Dir(second) != dir && syncDir(filepath.Dir(second)) != nil) {
		return ErrPair
	}
	dest := filepath.Join(dir, to)
	if err := os.Rename(live, dest); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		// Keep the undo record live when publication cannot be made durable.
		if to == pairDone {
			if undo := os.Rename(dest, live); undo != nil {
				return errors.Join(err, undo)
			}
		}
		return err
	}
	// The outcome is durable. Leave any failed housekeeping to the next lock.
	if clearPair(dest) == nil {
		_ = syncDir(dir)
	}
	return nil
}

// Stage all three writes before issuing the first barrier. Journaled
// filesystems can then commit the related updates together. Every file
// still gets a checked fsync and close before the directory is published.
func stagePair(stage string, a, b, record []byte) error {
	var files [3]*os.File
	defer func() {
		for _, f := range files {
			if f != nil {
				_ = f.Close()
			}
		}
	}()
	data := [3][]byte{a, b, record}
	for i, name := range []string{"new0", "new1", "journal"} {
		f, err := os.OpenFile(filepath.Join(stage, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		files[i] = f
		if fi, err := f.Stat(); err != nil {
			return err
		} else if fi.Mode() != 0600 {
			if err = f.Chmod(0600); err != nil {
				return err
			}
		}
		if _, err = f.Write(data[i]); err != nil {
			return err
		}
	}
	for i, f := range files {
		if err := f.Sync(); err != nil {
			return err
		}
		err := f.Close()
		files[i] = nil
		if err != nil {
			return err
		}
	}
	return nil
}

func WritePrivatePair(first string, a []byte, second string, b []byte) error {
	return writePrivatePair(first, a, second, b, os.Rename)
}

func writePrivatePair(first string, a []byte, second string, b []byte, publish func(string, string) error) error {
	dir := filepath.Dir(first)
	rel, err := filepath.Rel(dir, second)
	if err != nil || first != filepath.Join(dir, "secrets.yaml") || second != companion(dir, rel) || second == "" {
		return ErrPair
	}
	if ok, e := realDir(dir); !ok || e != nil {
		return ErrPair
	}
	if PairPending(dir) {
		return ErrPair
	}
	stage := filepath.Join(dir, pairStage)
	live := filepath.Join(dir, pairLive)
	if err = os.Mkdir(stage, 0700); err != nil {
		return err
	}
	defer func() {
		if stage != "" {
			_ = clearPair(stage)
		}
	}()
	paths := [2]string{first, second}
	fields := []string{"1", rel, "", "", SHA256Hex(a), SHA256Hex(b)}
	for i, name := range []string{"old0", "old1"} {
		h, e := fileDigest(paths[i])
		if e != nil {
			return e
		}
		fields[2+i] = h
		if h != "-" {
			if e = os.Link(paths[i], filepath.Join(stage, name)); e != nil {
				return e
			}
		}
	}
	body := strings.Join(fields, "\n")
	if err = stagePair(stage, a, b, []byte(SHA256Hex([]byte(body))+"\n"+body)); err != nil {
		return err
	}
	if err = syncDir(stage); err != nil {
		return err
	}
	if err = os.Rename(stage, live); err != nil {
		return err
	}
	stage = ""
	if err = syncDir(dir); err != nil {
		return err
	}
	for i, name := range []string{"new0", "new1"} {
		if err = publish(filepath.Join(live, name), paths[i]); err != nil {
			_, undo := RecoverPair(dir)
			return errors.Join(err, undo)
		}
	}
	if err = finishPair(dir, second, pairDone); err != nil {
		_, undo := RecoverPair(dir)
		return errors.Join(err, undo)
	}
	return nil
}
