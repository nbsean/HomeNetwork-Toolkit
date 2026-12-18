package policy

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Shared parsing helpers behind the native probe / endpoint APIs
// (exports_g3.go URLHost, URLQuote, ResolveEndpoints; verify_runtime.go).
// PR-G4 C5 removed the url-host / url-encode / json-field /
// resolve-endpoints __engine wrappers that used to sit here.

// pyURLHostname mirrors urllib.parse.urlsplit(url).hostname: lowercase host
// without brackets or userinfo; ok=false means urlsplit would raise ValueError.
func pyURLHostname(raw string) (string, bool) {
	rest := raw
	// Scheme is only consumed when it is a valid one (letters/digits/+.-).
	if i := strings.IndexByte(rest, ':'); i > 0 {
		scheme := rest[:i]
		valid := true
		for idx, r := range scheme {
			ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				(idx > 0 && (r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.'))
			if !ok {
				valid = false
				break
			}
		}
		if valid {
			rest = rest[i+1:]
		}
	}
	if !strings.HasPrefix(rest, "//") {
		return "", true
	}
	netloc := rest[2:]
	if end := strings.IndexAny(netloc, "/?#"); end >= 0 {
		netloc = netloc[:end]
	}
	if at := strings.LastIndexByte(netloc, '@'); at >= 0 {
		netloc = netloc[at+1:]
	}
	if netloc == "" {
		return "", true
	}
	if strings.HasPrefix(netloc, "[") {
		end := strings.IndexByte(netloc, ']')
		if end < 0 {
			return "", false
		}
		host := netloc[1:end]
		suffix := netloc[end+1:]
		if suffix != "" && !strings.HasPrefix(suffix, ":") {
			return "", false
		}
		if strings.HasPrefix(suffix, ":") {
			if p := suffix[1:]; p != "" && !allASCIIDigits(p) {
				return "", false
			}
		}
		return strings.ToLower(host), true
	}
	if strings.ContainsAny(netloc, "[]") {
		return "", false
	}
	host := netloc
	if i := strings.IndexByte(netloc, ':'); i >= 0 {
		host = netloc[:i]
		if p := netloc[i+1:]; p != "" && !allASCIIDigits(p) {
			return "", true // hostname still resolvable; only .port would raise
		}
	}
	return strings.ToLower(host), true
}

func allASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func pyQuoteSafeNone(text string) string {
	const upperhex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '_', c == '.', c == '-', c == '~':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(upperhex[c>>4])
			b.WriteByte(upperhex[c&0xf])
		}
	}
	return b.String()
}

// --- resolve-endpoints ------------------------------------------------------

// endpointSpec holds the Ruby resolve_runtime_endpoints fields in emit order.
type endpointSpec struct {
	ec, ecCls, ecConn string
	ecPort            int
	mp                int
	ba, baCls, baConn string
	sec               string
	secOK             bool
	authCred          string
}

// parseEndpointSpec validates fields in the exact Ruby order; a non-empty
// reason is the machine-readable ERR payload.
func parseEndpointSpec(m map[string]any) (endpointSpec, string) {
	var spec endpointSpec
	ecRaw, hasEC := m["external-controller"]
	if !hasEC || ecRaw == nil {
		return spec, "external_controller_invalid"
	}
	ecStr := pyToStr(ecRaw)
	if strings.ContainsAny(ecStr, "\n\r") {
		return spec, "external_controller_invalid"
	}
	ec := strings.TrimSpace(ecStr)
	idx := strings.LastIndexByte(ec, ':')
	if ec == "" || idx < 0 {
		return spec, "external_controller_invalid"
	}
	ecHost := ec[:idx]
	ecPortS := ec[idx+1:]
	if !allASCIIDigits(ecPortS) {
		return spec, "external_controller_port_invalid"
	}
	ecPort, _ := strconv.Atoi(ecPortS)
	if ecPort < 1 || ecPort > 65535 {
		return spec, "external_controller_port_invalid"
	}
	ecCls, ecConn := classifyHost(ecHost)
	if ecCls == "invalid" || ecCls == "public" {
		return spec, "external_controller_host_invalid"
	}

	mpRaw, hasMP := m["mixed-port"]
	if !hasMP {
		return spec, "mixed_port_invalid"
	}
	mp, ok := pyToInt(mpRaw)
	if !ok || mp < 1 || mp > 65535 {
		return spec, "mixed_port_invalid"
	}

	baRaw := ""
	if v, ok := m["bind-address"]; ok && v != nil {
		baRaw = pyToStr(v)
	}
	if strings.ContainsAny(baRaw, "\n\r") {
		return spec, "bind_address_invalid"
	}
	ba := strings.TrimSpace(baRaw)
	baCls, baConn := classifyHost(ba)
	if baCls == "invalid" || baCls == "public" {
		return spec, "bind_address_invalid"
	}

	sec := ""
	if v, ok := m["secret"]; ok && v != nil {
		sec = pyToStr(v)
	}
	secOK := strings.TrimSpace(sec) != "" && !strings.Contains(sec, "<INPUT_") &&
		!strings.ContainsAny(sec, "\n\r")
	if ecCls == "wildcard" && !secOK {
		return spec, "wildcard_controller_without_secret"
	}

	authCred := ""
	if arr, ok := m["authentication"].([]any); ok && len(arr) > 0 {
		first := pyToStr(arr[0])
		if !strings.Contains(first, ":") || strings.ContainsAny(first, "\n\r") {
			return spec, "authentication_invalid"
		}
		parts := strings.SplitN(first, ":", 2)
		if parts[0] == "" || parts[1] == "" {
			return spec, "authentication_invalid"
		}
		authCred = first
	}
	return endpointSpec{
		ec: ec, ecCls: ecCls, ecConn: ecConn, ecPort: ecPort, mp: mp,
		ba: ba, baCls: baCls, baConn: baConn, sec: sec, secOK: secOK, authCred: authCred,
	}, ""
}

func pyToStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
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
		return strconv.FormatFloat(x, 'g', -1, 64)
	default:
		return fmt.Sprint(x)
	}
}

func pyToInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		if x == float64(int64(x)) {
			return int(x), true
		}
	}
	return 0, false
}

// classifyHost mirrors the Ruby classifier in resolve_runtime_endpoints.
func classifyHost(h string) (class, connect string) {
	s := strings.TrimSpace(h)
	switch s {
	case "", "*", "0.0.0.0":
		return "wildcard", "127.0.0.1"
	case "::", "[::]":
		return "wildcard", "[::1]"
	}
	if strings.EqualFold(s, "localhost") {
		return "loopback", "127.0.0.1"
	}
	// Share the strict address parser with intent and routing. Classify
	// literal bytes, never unmap a v4-mapped v6 address into a private v4.
	bracketed := strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]")
	if bracketed {
		s = s[1 : len(s)-1]
	} else if strings.ContainsAny(s, "[]") {
		return "invalid", ""
	}
	// The existing endpoint format preserves an IPv6 scope in the
	// connection string, but excludes it from classification.
	host, scope, scoped := strings.Cut(s, "%")
	if scoped && strings.Contains(scope, "%") {
		return "invalid", ""
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "invalid", ""
	}
	if addr.Is4() {
		if bracketed || scoped {
			return "invalid", ""
		}
		o := addr.As4()
		a, b := o[0], o[1]
		if a == 127 {
			return "loopback", s
		}
		if a == 10 || a == 172 && b >= 16 && b <= 31 || a == 192 && b == 168 || a == 100 && b >= 64 && b <= 127 {
			return "private", s
		}
		return "public", ""
	}
	v6 := addr.As16()
	if v6 == [16]byte{} {
		return "wildcard", "[::1]"
	}
	if v6 == [16]byte{15: 1} {
		return "loopback", "[" + s + "]"
	}
	if v6[0]&0xfe == 0xfc || v6[0] == 0xfe && v6[1]&0xc0 == 0x80 {
		return "private", "[" + s + "]"
	}
	return "public", ""
}
