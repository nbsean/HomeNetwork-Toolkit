// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"strings"
)

// v2.1.0 tidy: a minimal reader of the core's GeoSite.dat (v2ray protobuf
// GeoSiteList). Only the categories asked for are decoded; nothing is kept
// beyond the returned matchers. GEOSITE rules match through this very file.

// domainMatcher is one domain entry: kind 'k' keyword, 's' suffix (the
// domain and its subdomains), 'f' full, '?' unknown (regex / wildcard).
type domainMatcher struct {
	kind byte
	v    string
}

func pbVarint(b []byte, i int) (uint64, int, bool) {
	var x uint64
	for s := uint(0); i < len(b) && s < 64; s += 7 {
		c := b[i]
		i++
		x |= uint64(c&0x7f) << s
		if c < 0x80 {
			return x, i, true
		}
	}
	return 0, i, false
}

// pbFields walks one message: fn gets the field number, wire type and the
// payload (length-delimited) or nil; false stops on malformed input.
func pbFields(b []byte, fn func(num uint64, wt byte, data []byte, val uint64) bool) bool {
	for i := 0; i < len(b); {
		k, n, ok := pbVarint(b, i)
		if !ok {
			return false
		}
		i = n
		num, wt := k>>3, byte(k&7)
		switch wt {
		case 0:
			v, n, ok := pbVarint(b, i)
			if !ok || !fn(num, wt, nil, v) {
				return false
			}
			i = n
		case 2:
			l, n, ok := pbVarint(b, i)
			if !ok || uint64(len(b)-n) < l {
				return false
			}
			if !fn(num, wt, b[n:n+int(l)], 0) {
				return false
			}
			i = n + int(l)
		case 1:
			i += 8
		case 5:
			i += 4
		default:
			return false
		}
	}
	return true
}

// geositeCategories decodes the requested categories ("name" or
// "name@attr") of a GeoSite.dat image; a category absent from the file is
// absent from the result.
func geositeCategories(dat []byte, want []string) map[string][]domainMatcher {
	return readCategories(dat, want, 0)
}

func readCategories(dat []byte, want []string, maxSite int) map[string][]domainMatcher {
	out, accept := categoryReader(want)
	pbFields(dat, func(num uint64, wt byte, site []byte, _ uint64) bool {
		if num == 1 && wt == 2 && (maxSite == 0 || len(site) <= maxSite) {
			accept(site)
		}
		return true
	})
	return out
}

// GeoStream must consume a size-bounded stable cache or return false.
type GeoStream func(func(io.Reader) bool) bool

const smallSite = 96 << 10

// Never retain the entire GeoSite file on a small router. Only targeted
// inspection scans oversized categories, and unstable reads discard all hits.
func streamMatches(ctx context.Context, stream GeoStream, want []string, targets []domainMatcher) map[string][]domainMatcher {
	out, accept := categoryReader(want)
	filter := newSiteFilter(want, targets)
	ok := stream(func(src io.Reader) bool {
		r := bufio.NewReaderSize(src, 32<<10)
		scratch := make([]byte, smallSite)
		for {
			if ctx.Err() != nil {
				return false
			}
			if _, err := r.Peek(1); err != nil {
				return err == io.EOF
			}
			key, err := binary.ReadUvarint(r)
			if err != nil || key != 10 {
				return false
			}
			size, err := binary.ReadUvarint(r)
			if err != nil || size > 6<<20 {
				return false
			}
			if size > smallSite {
				if !filter.large(ctx, r, int(size), scratch, out) {
					return false
				}
				continue
			}
			site := scratch[:size]
			if _, err := io.ReadFull(r, site); err != nil {
				return false
			}
			accept(site)
		}
	})
	if !ok {
		return map[string][]domainMatcher{}
	}
	return out
}

func categoryReader(want []string) (map[string][]domainMatcher, func([]byte)) {
	need := map[string][]string{} // country code -> requested keys
	for _, w := range want {
		name, _, _ := strings.Cut(strings.ToLower(w), "@")
		need[name] = append(need[name], strings.ToLower(w))
	}
	out := map[string][]domainMatcher{}
	return out, func(site []byte) {
		var code string
		pbFields(site, func(n uint64, w byte, d []byte, _ uint64) bool {
			if n == 1 && w == 2 {
				code = strings.ToLower(string(d))
				return false
			}
			return true
		})
		keys := need[code]
		if len(keys) == 0 {
			return
		}
		for _, k := range keys {
			_, attr, hasAttr := strings.Cut(k, "@")
			ms := []domainMatcher{}
			pbFields(site, func(field uint64, wire byte, d []byte, _ uint64) bool {
				if field != 2 || wire != 2 {
					return true
				}
				// Unfiltered categories need no attributes. For a filtered
				// one retain just the match, never a list per domain.
				typ, val, matched := uint64(0), "", !hasAttr
				pbFields(d, func(n uint64, w byte, x []byte, v uint64) bool {
					switch {
					case n == 1 && w == 0:
						typ = v
					case n == 2 && w == 2:
						val = strings.ToLower(string(x))
					case n == 3 && w == 2 && !matched:
						pbFields(x, func(an uint64, aw byte, ax []byte, _ uint64) bool {
							if an == 1 && aw == 2 {
								matched = strings.ToLower(string(ax)) == attr
							}
							return !matched
						})
					}
					return true
				})
				if !matched {
					return true
				}
				kind := byte('?')
				switch typ {
				case 0:
					kind = 'k'
				case 2:
					kind = 's'
				case 3:
					kind = 'f'
				}
				ms = append(ms, domainMatcher{kind, val})
				return true
			})
			out[k] = ms
		}
	}
}
