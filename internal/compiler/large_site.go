// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"strings"
)

// Large categories are hints for a bounded set of local queries. Never
// materialize the full list or use a hit as proof of safe deletion.
type siteFilter struct {
	wanted, parents, exact, suffix map[string]bool
	remaining                      int
	lengths                        [254]bool
}

func newSiteFilter(want []string, targets []domainMatcher) siteFilter {
	f := siteFilter{wanted: map[string]bool{}, parents: map[string]bool{}, exact: map[string]bool{}, suffix: map[string]bool{}, remaining: 2048}
	for _, s := range want {
		f.wanted[strings.ToLower(s)] = true
	}
	for _, m := range targets {
		if m.kind == 's' {
			f.suffix[m.v] = true
		} else {
			f.exact[m.v] = true
		}
		for s := m.v; s != "" && len(f.parents) < 4096; {
			f.parents[s] = true
			if len(s) < len(f.lengths) {
				f.lengths[len(s)] = true
			}
			_, s, _ = strings.Cut(s, ".")
		}
	}
	return f
}

// Keep the common lowercase lookup allocation-free, including parent suffixes.
func (f *siteFilter) match(v []byte, kind byte) bool {
	if kind == 's' && f.parents[string(v)] || kind == 'f' && f.exact[string(v)] {
		return true
	}
	if len(f.suffix) == 0 {
		return false
	}
	for {
		if f.suffix[string(v)] {
			return true
		}
		i := bytes.IndexByte(v, '.')
		if i < 0 {
			return false
		}
		v = v[i+1:]
	}
}

// Decode in chunks. A message split across reads is carried into the next
// chunk. Large fields can be skipped without allocating their declared size.
func (f *siteFilter) large(ctx context.Context, r *bufio.Reader, left int, buf []byte, out map[string][]domainMatcher) bool {
	var code string
	used := 0
	for left > 0 || used > 0 {
		if ctx.Err() != nil {
			return false
		}
		if f.remaining == 0 || len(f.exact)+len(f.suffix) == 0 {
			_, err := r.Discard(left)
			return err == nil
		}
		n := min(left, len(buf)-used)
		if _, err := io.ReadFull(r, buf[used:used+n]); err != nil {
			return false
		}
		left -= n
		data := buf[:used+n]
		for len(data) > 0 {
			if len(data) < 2 {
				break
			}
			key, k := uint64(data[0]), 1
			if key >= 128 {
				key, k = binary.Uvarint(data)
				if k == 0 {
					break
				}
			}
			if k < 0 || key&7 != 2 {
				return false
			}
			if k == len(data) {
				break
			}
			size, m := uint64(data[k]), 1
			if size >= 128 {
				size, m = binary.Uvarint(data[k:])
			}
			if m == 0 {
				break
			}
			if m < 0 || size > uint64(len(data)-k-m+left) {
				return false
			}
			end := k + m + int(size)
			if end > len(data) {
				if end <= len(buf) {
					break
				}
				skip := end - len(data)
				if _, err := r.Discard(skip); err != nil {
					return false
				}
				left -= skip
				data = nil
				break
			}
			b := data[k+m : end]
			data = data[end:]
			if key == 10 {
				code = strings.ToLower(string(b))
				if !f.wanted[code] {
					_, err := r.Discard(left)
					return err == nil
				}
				continue
			}
			if key != 18 || code == "" || len(b) > 1024 {
				continue
			}
			var typ uint64
			var value []byte
			// The common two-field domain has single-byte tags and lengths.
			// Extra attributes and other encodings use the general parser.
			if len(b) >= 4 && b[0] == 8 && b[1] < 128 && b[2] == 18 && b[3] < 128 && int(b[3]) == len(b)-4 {
				typ = uint64(b[1])
				value = b[4:]
			} else if !pbFields(b, func(num uint64, w byte, x []byte, v uint64) bool {
				if num == 1 && w == 0 {
					typ = v
				}
				if num == 2 && w == 2 {
					value = x
				}
				return true
			}) {
				return false
			}
			if len(value) == 0 || len(value) > 253 || typ != 2 && typ != 3 {
				continue
			}
			if len(f.suffix) == 0 && !f.lengths[len(value)] {
				continue
			}
			kind := byte('f')
			if typ == 2 {
				kind = 's'
			}
			for _, c := range value {
				if c >= 'A' && c <= 'Z' {
					value = bytes.ToLower(value)
					break
				}
			}
			if f.match(value, kind) {
				out[code] = append(out[code], domainMatcher{kind, string(value)})
				f.remaining--
				if f.remaining == 0 {
					_, err := r.Discard(left)
					return err == nil
				}
			}
		}
		used = copy(buf, data)
		if used > 0 && (used == len(buf) || left == 0) {
			return false
		}
	}
	return true
}
