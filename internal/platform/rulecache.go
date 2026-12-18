// SPDX-License-Identifier: GPL-3.0-or-later
package platform

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// The GeoSite file is large compared with available router memory. Avoid
// the temporary copies made by repeatedly growing a ReadAll buffer.
func ReadInspectionCache(path string, limit int) []byte {
	f, info := openRuleCache(path, limit)
	if f == nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, int(info.Size()))
	if _, err := io.ReadFull(f, b); err != nil {
		return nil
	}
	if after, err := f.Stat(); err != nil || !SameRevision(info, after) {
		return nil
	}
	return b
}

// VisitInspectionCache uses the same no-follow, size and revision checks
// as the buffered path. The visitor must discard results on failure.
func VisitInspectionCache(path string, limit int, visit func(io.Reader) bool) bool {
	f, info := openRuleCache(path, limit)
	if f == nil {
		return false
	}
	defer f.Close()
	input := io.LimitedReader{R: f, N: info.Size()}
	if !visit(&input) || input.N != 0 {
		return false
	}
	after, err := f.Stat()
	return err == nil && SameRevision(info, after)
}

func openRuleCache(path string, limit int) (*os.File, os.FileInfo) {
	f, info := openCacheSource(path)
	if f != nil && info.Size() > int64(limit) {
		f.Close()
		return nil, nil
	}
	return f, info
}

func openCacheSource(path string) (*os.File, os.FileInfo) {
	if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() {
		return nil, nil
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, nil
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		f.Close()
		return nil, nil
	}
	return f, info
}

// CopyRuleCache writes exclusively into the private candidate directory.
// A failed copy aborts preflight; its caller removes the entire directory.
func CopyRuleCache(path, dst string, limit int) int {
	n, err := BackupRuleCache(path, dst, limit)
	if err != nil {
		return -1
	}
	return n
}

// ErrCacheBudget identifies a real, nonempty file before any bytes are copied.
var ErrCacheBudget = errors.New("rule backup budget exceeded")

// BackupRuleCache preserves write errors for the rollback summary. A missing
// or ineligible input is not a failed write. Never forward raw errors to RPC.
func BackupRuleCache(path, dst string, limit int) (int, error) {
	src, info := openCacheSource(path)
	if src == nil {
		return 0, os.ErrInvalid
	}
	defer src.Close()
	if info.Size() > int64(limit) {
		return 0, ErrCacheBudget
	}
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, err
	}
	if err := copyCacheData(f, src, info); err != nil {
		// Failed copies are not charged to the remaining backup budget.
		_ = os.Remove(dst)
		return 0, err
	}
	return int(info.Size()), nil
}

// Copy only the size checked on open. Both backup and restore must
// complete the write, fsync and verify the same source revision.
func copyCacheData(f, src *os.File, info os.FileInfo) error {
	n, err := io.CopyN(f, src, info.Size())
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	after, err := src.Stat()
	if err != nil {
		return err
	}
	if n != info.Size() || !SameRevision(info, after) {
		return errors.New("rule cache changed during copy")
	}
	return nil
}

// CacheResult intentionally contains no path, provider name or raw error.
type CacheResult uint8

const (
	CacheFailed CacheResult = iota
	CacheKept
	CacheFilledMissing
	CacheFilledEmpty
	CacheChanged
	CacheNoSpace
	CacheNoLink
)

// CacheWriteError classifies a failed write without retaining its path.
func CacheWriteError(err error) CacheResult {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return CacheNoSpace
	}
	return CacheFailed
}

func cacheLinkError(err error) CacheResult {
	switch {
	case errors.Is(err, os.ErrExist):
		return CacheChanged
	case errors.Is(err, syscall.EOPNOTSUPP), errors.Is(err, syscall.ENOSYS), errors.Is(err, syscall.EPERM):
		return CacheNoLink
	default:
		return CacheWriteError(err)
	}
}

// RestoreRuleCache publishes a bounded private backup only into a missing
// or still-empty slot. Never truncate the live file during a slow copy.
func RestoreRuleCache(path, dst string, limit int) CacheResult {
	return copyCheckedCache(path, dst, limit, false)
}

// SaveProviderCache is the only replace-existing mode. Its destination is
// the private backup, never a running provider. A restore must not overwrite
// a nonempty file even if the core replaces it during the copy.
func SaveProviderCache(path, dst string) CacheResult {
	return copyCheckedCache(path, dst, int(^uint(0)>>1), true)
}

// Compare without accumulating either file in the heap. A read error is
// not evidence of a difference. Leave the previous backup alone on error.
func cacheDiffers(src *os.File, dst string, before os.FileInfo) (bool, error) {
	if before.Mode() != 0600 || !privateOwner(before) {
		return true, nil
	}
	f, err := openNoFollow(dst)
	if err != nil {
		return false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !SameRevision(before, st) {
		return false, ErrNotRegular
	}
	var a, b [8192]byte
	for left := before.Size(); left > 0; {
		n := min(int64(len(a)), left)
		if _, err := io.ReadFull(src, a[:n]); err != nil {
			return false, err
		}
		if _, err := io.ReadFull(f, b[:n]); err != nil {
			return false, err
		}
		if !bytes.Equal(a[:n], b[:n]) {
			_, err := src.Seek(0, io.SeekStart)
			return true, err
		}
		left -= n
	}
	return false, nil
}

// DiscardDuplicatePark only ever removes the disposable .park file. Its
// independently verified backup stays private and is copied on restoration,
// never linked to a writable live cache. Called under the transaction lock.
func DiscardDuplicatePark(park string, info os.FileInfo, cutoff time.Time) bool {
	backup, ok := strings.CutSuffix(park, ".park")
	if !ok || !oldPrivateCache(info, cutoff) {
		return false
	}
	dir := filepath.Dir(park)
	parent, err := os.Lstat(dir)
	if err != nil || !PrivateCacheDirectory(parent) {
		return false
	}
	verified, err := os.Lstat(backup)
	if err != nil || verified.Size() != info.Size() || !oldPrivateCache(verified, cutoff) {
		return false
	}
	f, current := openCacheSource(park)
	if f == nil {
		return false
	}
	defer f.Close()
	if !SameRevision(info, current) {
		return false
	}
	if differs, err := cacheDiffers(f, backup, verified); err != nil || differs {
		return false
	}
	stable := func(path string, before os.FileInfo) bool {
		after, err := os.Lstat(path)
		return err == nil && SameRevision(before, after)
	}
	if !stable(dir, parent) || !stable(backup, verified) || !stable(park, info) {
		return false
	}
	return os.Remove(park) == nil
}

func copyCheckedCache(path, dst string, limit int, replace bool) CacheResult {
	dir := filepath.Dir(dst)
	parent, err := os.Lstat(dir)
	if err != nil || !parent.IsDir() {
		return CacheFailed
	}
	before, err := os.Lstat(dst)
	if !os.IsNotExist(err) {
		if err != nil || !before.Mode().IsRegular() {
			return CacheFailed
		}
		if !replace && before.Size() != 0 {
			return CacheKept
		}
	}
	src, info := openRuleCache(path, limit)
	if src == nil {
		return CacheFailed
	}
	defer src.Close()
	if !replace && (info.Mode() != 0600 || !privateOwner(info)) {
		return CacheFailed
	}
	if replace && before != nil && before.Size() == info.Size() {
		changed, err := cacheDiffers(src, dst, before)
		if err != nil {
			return CacheFailed
		}
		if !changed {
			return CacheKept
		}
	}
	f, err := os.CreateTemp(dir, ".homenet-cache-")
	if err != nil {
		return CacheWriteError(err)
	}
	tmp := f.Name()
	defer func() {
		if tmp != "" {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return CacheWriteError(err)
	}
	if err := copyCacheData(f, src, info); err != nil {
		return CacheWriteError(err)
	}
	if after, e := os.Lstat(path); e != nil || !SameRevision(info, after) {
		return CacheFailed
	}
	if after, e := os.Lstat(dir); e != nil || !after.IsDir() || !os.SameFile(parent, after) {
		return CacheFailed
	}
	status := publishCache(tmp, dst, before)
	if status == CacheFilledMissing || status == CacheFilledEmpty {
		tmp = ""
		if err := syncDir(dir); err != nil {
			return CacheWriteError(err)
		}
	}
	return status
}

func publishCache(tmp, dst string, before os.FileInfo) CacheResult {
	if before == nil {
		// No-clobber publish if the core filled the slot during recovery.
		if err := os.Link(tmp, dst); err != nil {
			return cacheLinkError(err)
		}
		if err := os.Remove(tmp); err != nil {
			return CacheWriteError(err)
		}
		return CacheFilledMissing
	}
	if after, err := os.Lstat(dst); os.IsNotExist(err) || err == nil && !SameRevision(before, after) {
		return CacheChanged
	} else if err != nil {
		return CacheFailed
	}
	if err := os.Rename(tmp, dst); err != nil {
		return CacheWriteError(err)
	}
	return CacheFilledEmpty
}

// Bounded stdout. Do not let malformed cache contents fill an RPC buffer.
type ruleOutput struct {
	buf   bytes.Buffer
	limit int
}

func (w *ruleOutput) Write(b []byte) (int, error) {
	if len(b) > w.limit-w.buf.Len() {
		return 0, io.ErrShortBuffer
	}
	return w.buf.Write(b)
}

// DecodeDomainCache uses Mihomo's offline converter, not the running
// controller. The caller supplies a bounded, no-follow read of a local MRS.
func DecodeDomainCache(ctx context.Context, core string, b []byte, limit int) []byte {
	if len(b) < 4 || !bytes.Equal(b[:4], []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		return nil
	}
	out := &ruleOutput{limit: limit}
	cmd := newCmd(core, []string{"convert-ruleset", "domain", "mrs", "/dev/stdin", "/dev/stdout"}, nil, "", bytes.NewReader(b), out, io.Discard)
	if ctx.Err() != nil || cmd.Start() != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = cmd.Process.Kill() })
	defer stop()
	if cmd.Wait() != nil || ctx.Err() != nil {
		return nil
	}
	return out.buf.Bytes()
}
