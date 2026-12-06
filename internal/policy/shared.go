package policy

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Shared file / JSON helpers of the snapshot and restore engine (kept byte-
// compatible with existing snapshot manifests).

// pyJSONEncodeSorted mirrors json.dumps(value, ensure_ascii=False, indent=2,
// sort_keys=True): insertion-independent, two-space indented, LF output.
func pyJSONEncodeSorted(v any) string {
	return encodeJSONValue(v, 0)
}

func encodeJSONValue(v any, indent int) string {
	pad := strings.Repeat(" ", indent)
	childPad := strings.Repeat(" ", indent+2)
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			return "{}"
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = childPad + pyJSONQuote(k) + ": " + encodeJSONValue(x[k], indent+2)
		}
		return "{\n" + strings.Join(parts, ",\n") + "\n" + pad + "}"
	case []any:
		if len(x) == 0 {
			return "[]"
		}
		parts := make([]string, len(x))
		for i, item := range x {
			parts[i] = childPad + encodeJSONValue(item, indent+2)
		}
		return "[\n" + strings.Join(parts, ",\n") + "\n" + pad + "]"
	case string:
		return pyJSONQuote(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case nil:
		return "null"
	default:
		return pyJSONQuote(fmt.Sprint(x))
	}
}

func isFileNoLink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular()
}

func copyTo(dst *os.File, src *os.File) (int64, error) {
	buf := make([]byte, 65536)
	var total int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := fsWrite(dst, buf[:n]); werr != nil {
				return total, werr
			}
			total += int64(n)
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

func atomicSymlink(target, linkPath string) error {
	if err := ensureParent(linkPath); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d.%s", linkPath, os.Getpid(), randHex(4))
	if lexists(tmp) {
		_ = fsRemove(tmp)
	}
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := fsRename(tmp, linkPath); err != nil {
		_ = fsRemove(tmp)
		return err
	}
	return nil
}

func atomicRestoreFromBackup(bakPath, dstPath string, mode os.FileMode, tag string) error {
	if bakPath == "" || !isFileNoLink(bakPath) {
		return fmt.Errorf("缺少恢复副本 %s", bakPath)
	}
	tmp := fmt.Sprintf("%s.%s.%d.%s", dstPath, tag, os.Getpid(), randHex(4))
	src, err := fsOpen(bakPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := fsOpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := copyTo(dst, src); err != nil {
		dst.Close()
		_ = fsRemove(tmp)
		return err
	}
	dst.Sync()
	dst.Close()
	if err := fsChmod(tmp, mode); err != nil { // D-e
		_ = fsRemove(tmp)
		return err
	}
	if err := fsRename(tmp, dstPath); err != nil {
		_ = fsRemove(tmp)
		return err
	}
	return nil
}

func fileIsFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// pyJSONQuote mirrors json.dumps(value, ensure_ascii=False).
func pyJSONQuote(s string) string {
	return pyJSONQuoteMode(s, false)
}

func pyJSONQuoteMode(s string, asciiOnly bool) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				writef(&b, `\u%04x`, r)
				continue
			}
			if asciiOnly && r > 0x7e {
				if r > 0xffff {
					r1, r2 := utf16Pair(r)
					writef(&b, `\u%04x\u%04x`, r1, r2)
				} else {
					writef(&b, `\u%04x`, r)
				}
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func utf16Pair(r rune) (rune, rune) {
	r -= 0x10000
	return 0xD800 + (r >> 10), 0xDC00 + (r & 0x3FF)
}

func writef(b *strings.Builder, format string, args ...any) {
	b.WriteString(fmt.Sprintf(format, args...))
}
