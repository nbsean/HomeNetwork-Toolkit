package runtime

import "strings"

// shlexSplit is a POSIX-mode port of Python shlex.split (comments disabled,
// as shlex.split uses comments=False): whitespace splitting, single quotes
// literal, double quotes with backslash escaping of \ " $ ` and newline,
// backslash escapes outside quotes. ok=false on unterminated quote/escape
// (Python raises ValueError; the caller then falls back to str.split()).
func shlexSplit(s string) ([]string, bool) {
	var out []string
	var cur strings.Builder
	inTok := false
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case c == '\'':
			j := i + 1
			for j < len(rs) && rs[j] != '\'' {
				cur.WriteRune(rs[j])
				j++
			}
			if j >= len(rs) {
				return nil, false
			}
			i, inTok = j, true
		case c == '"':
			j, ok := shlexDouble(rs, i+1, &cur)
			if !ok {
				return nil, false
			}
			i, inTok = j, true
		case c == '\\':
			if i+1 >= len(rs) {
				return nil, false
			}
			i++
			cur.WriteRune(rs[i])
			inTok = true
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteRune(c)
			inTok = true
		}
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out, true
}

func shlexDouble(rs []rune, j int, cur *strings.Builder) (int, bool) {
	for j < len(rs) && rs[j] != '"' {
		if rs[j] == '\\' && j+1 < len(rs) && strings.ContainsRune("\\\"$`\n", rs[j+1]) {
			j++
		}
		cur.WriteRune(rs[j])
		j++
	}
	return j, j < len(rs)
}
