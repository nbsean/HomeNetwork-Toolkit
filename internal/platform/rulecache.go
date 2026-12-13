// SPDX-License-Identifier: GPL-3.0-or-later
package platform

import (
	"bytes"
	"context"
	"io"
	"os"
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
	if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() {
		return nil, nil
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, nil
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > int64(limit) {
		f.Close()
		return nil, nil
	}
	return f, info
}

// CopyRuleCache writes exclusively into the private candidate directory.
// A failed copy aborts preflight; its caller removes the entire directory.
func CopyRuleCache(path, dst string, limit int) int {
	src, info := openRuleCache(path, limit)
	if src == nil {
		return -1
	}
	defer src.Close()
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return -1
	}
	n, err := io.CopyN(f, src, info.Size())
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil || n != info.Size() {
		return -1
	}
	if after, e := src.Stat(); e != nil || !SameRevision(info, after) {
		return -1
	}
	return int(n)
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
