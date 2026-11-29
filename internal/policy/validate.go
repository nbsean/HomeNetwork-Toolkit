package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

// pyJSONDecoder decodes a single JSON scalar with Python json.loads wording.
type pyJSONDecoder struct {
	s string
	i int
}

func newJSONStringDecoder(s string) *pyJSONDecoder { return &pyJSONDecoder{s: s} }

func (d *pyJSONDecoder) decode() (string, error) {
	d.skipWS()
	if d.i >= len(d.s) {
		return "", errors.New("Expecting value")
	}
	if d.s[d.i] != '"' {
		// Only a JSON string is useful for a YAML double-quoted scalar. Parse a
		// small literal subset so python's type error surfaces unchanged.
		switch c := d.s[d.i]; {
		case c == '{' || c == '[':
			return "", errors.New("Expecting value")
		case c == 't' && strings.HasPrefix(d.s[d.i:], "true"):
			d.i += 4
			return "", errNotString
		case c == 'f' && strings.HasPrefix(d.s[d.i:], "false"):
			d.i += 5
			return "", errNotString
		case c == 'n' && strings.HasPrefix(d.s[d.i:], "null"):
			d.i += 4
			return "", errNotString
		case c == '-' || (c >= '0' && c <= '9'):
			if d.skipNumber() {
				return "", errNotString
			}
			return "", errors.New("Expecting value")
		default:
			return "", errors.New("Expecting value")
		}
	}
	out, err := d.str()
	if err != nil {
		return "", err
	}
	d.skipWS()
	if d.i != len(d.s) {
		return "", errors.New("Extra data")
	}
	return out, nil
}

var errNotString = errors.New("not a string")

// skipNumber accepts a JSON number token (already at its first byte).
func (d *pyJSONDecoder) skipNumber() bool {
	start := d.i
	if d.i < len(d.s) && d.s[d.i] == '-' {
		d.i++
	}
	digits := 0
	for d.i < len(d.s) && d.s[d.i] >= '0' && d.s[d.i] <= '9' {
		d.i++
		digits++
	}
	if digits == 0 {
		return false
	}
	if d.i < len(d.s) && d.s[d.i] == '.' {
		d.i++
		frac := 0
		for d.i < len(d.s) && d.s[d.i] >= '0' && d.s[d.i] <= '9' {
			d.i++
			frac++
		}
		if frac == 0 {
			d.i = start
			return false
		}
	}
	if d.i < len(d.s) && (d.s[d.i] == 'e' || d.s[d.i] == 'E') {
		d.i++
		if d.i < len(d.s) && (d.s[d.i] == '+' || d.s[d.i] == '-') {
			d.i++
		}
		exp := 0
		for d.i < len(d.s) && d.s[d.i] >= '0' && d.s[d.i] <= '9' {
			d.i++
			exp++
		}
		if exp == 0 {
			d.i = start
			return false
		}
	}
	return true
}

func (d *pyJSONDecoder) skipWS() {
	for d.i < len(d.s) {
		switch d.s[d.i] {
		case ' ', '\t', '\n', '\r':
			d.i++
		default:
			return
		}
	}
}

func (d *pyJSONDecoder) hex4() (rune, bool) {
	if d.i+4 > len(d.s) {
		return 0, false
	}
	n, err := strconv.ParseUint(d.s[d.i:d.i+4], 16, 32)
	if err != nil {
		return 0, false
	}
	d.i += 4
	return rune(n), true
}

func (d *pyJSONDecoder) str() (string, error) {
	d.i++ // opening quote
	var b strings.Builder
	for d.i < len(d.s) {
		c := d.s[d.i]
		switch {
		case c == '"':
			d.i++
			return b.String(), nil
		case c == '\\':
			d.i++
			if d.i >= len(d.s) {
				return "", errors.New("Unterminated string starting at")
			}
			e := d.s[d.i]
			d.i++
			switch e {
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case '/':
				b.WriteByte('/')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, ok := d.hex4()
				if !ok {
					return "", errors.New("Invalid \\uXXXX escape")
				}
				b.WriteRune(r)
			default:
				return "", errors.New("Invalid \\escape")
			}
		case c < 0x20:
			return "", errors.New("Invalid control character at")
		case c < 0x80:
			b.WriteByte(c)
			d.i++
		default:
			// Copy a full UTF-8 rune; Python's JSON decoder validates UTF-8
			// input before this point, so invalid bytes are impossible here.
			r, size := utf8.DecodeRuneInString(d.s[d.i:])
			b.WriteRune(r)
			d.i += size
		}
	}
	return "", errors.New("Unterminated string starting at")
}

// pyJSONQuote mirrors json.dumps(value, ensure_ascii=False).
func pyJSONQuote(s string) string {
	return pyJSONQuoteMode(s, false)
}

// pyJSONQuoteASCII mirrors json.dumps(value) (ensure_ascii=True).
func pyJSONQuoteASCII(s string) string {
	return pyJSONQuoteMode(s, true)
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

// ValidateHostOrDomain mirrors validate_host_or_domain.
func ValidateHostOrDomain(val string) bool {
	val = pyStrip(val)
	if val == "" || pyHasSpace(val) {
		return false
	}
	host := strings.Trim(val, "[]")
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return matchDomainRE(val)
}

// matchDomainRE hand-implements DOMAIN_RE (RE2 has no lookarounds):
//
//	^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)
//	(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$
func matchDomainRE(s string) bool {
	if len(s) < 1 || len(s) > 253 {
		return false
	}
	body := strings.TrimSuffix(s, ".")
	if body == "" {
		return false
	}
	for _, label := range strings.Split(body, ".") {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			if !ok {
				return false
			}
		}
	}
	return true
}

var allowedGitHubHosts = map[string]bool{
	"gist.githubusercontent.com": true,
	"raw.githubusercontent.com":  true,
	"api.github.com":             true,
}

type pyURL struct {
	scheme  string
	hasUser bool
	hasPass bool
	host    string
	port    int
	hasPort bool
	path    string
}

// pyURLSplit mirrors urllib.parse.urlsplit for the fields the validator
// reads. ws reasons mirror the Python exceptions that urlsplit raises.
func pyURLSplit(raw string) (pyURL, string) {
	var u pyURL
	s := raw
	// Scheme: [A-Za-z][A-Za-z0-9+.-]*:
	j := 0
	if j < len(s) && isASCIIAlpha(s[j]) {
		j++
		for j < len(s) && (isASCIIAlnum(s[j]) || s[j] == '+' || s[j] == '-' || s[j] == '.') {
			j++
		}
		if j < len(s) && s[j] == ':' {
			u.scheme = s[:j]
			s = s[j+1:]
		}
	}
	rest := s
	if strings.HasPrefix(rest, "//") {
		rest = rest[2:]
		end := strings.IndexAny(rest, "/?#")
		netloc := rest
		if end >= 0 {
			netloc = rest[:end]
			rest = rest[end:]
		} else {
			rest = ""
		}
		if reason := parsePyNetloc(netloc, &u); reason != "" {
			return u, reason
		}
	}
	// Path ends at '?' or '#'.
	cut := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == '?' || rest[i] == '#' {
			cut = i
			break
		}
	}
	u.path = rest[:cut]
	return u, ""
}

// parsePyNetloc fills userinfo flags, host and port from the netloc; a
// non-empty return is the urlsplit exception reason.
func parsePyNetloc(netloc string, u *pyURL) string {
	at := strings.LastIndex(netloc, "@")
	hostport := netloc
	if at >= 0 {
		userinfo := netloc[:at]
		hostport = netloc[at+1:]
		u.hasUser = true
		if strings.Contains(userinfo, ":") {
			u.hasPass = true
		}
	}
	if strings.HasPrefix(hostport, "[") {
		return parsePyBracketHost(hostport, u)
	}
	host, port, found := strings.Cut(hostport, ":")
	u.host = strings.ToLower(host)
	if found {
		return parsePyPort(port, u)
	}
	return ""
}

// parsePyBracketHost handles "[IPv6](:port)?" (zone id stripped before the
// address check, as urlsplit does).
func parsePyBracketHost(hostport string, u *pyURL) string {
	closeIdx := strings.Index(hostport, "]")
	if closeIdx < 0 {
		return "URL 解析失败: Invalid IPv6 URL"
	}
	inside := hostport[1:closeIdx]
	checkHost := inside
	if pct := strings.Index(checkHost, "%25"); pct >= 0 {
		checkHost = checkHost[:pct]
	} else if pct := strings.Index(checkHost, "%"); pct >= 0 {
		checkHost = checkHost[:pct]
	}
	if _, err := netip.ParseAddr(checkHost); err != nil {
		return fmt.Sprintf("URL 解析失败: '%s' does not appear to be an IPv4 or IPv6 address", inside)
	}
	u.host = strings.ToLower(checkHost)
	after := hostport[closeIdx+1:]
	if after != "" && !strings.HasPrefix(after, ":") {
		return "URL 解析失败: Invalid IPv6 URL"
	}
	if strings.HasPrefix(after, ":") {
		return parsePyPort(after[1:], u)
	}
	return ""
}

// parsePyPort mirrors urlsplit().port: empty -> None, non-digit or
// out-of-range -> ValueError (reported as URL 端口格式非法).
func parsePyPort(port string, u *pyURL) string {
	if port == "" {
		return ""
	}
	if !isASCIIDigits(port) {
		return "URL 端口格式非法"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n > 65535 {
		return "URL 端口格式非法"
	}
	u.port = n
	u.hasPort = true
	return ""
}

func isASCIIAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isASCIIAlnum(c byte) bool { return isASCIIAlpha(c) || (c >= '0' && c <= '9') }

// ValidateGitHubURL mirrors validate_github_url.
func ValidateGitHubURL(url string) (bool, string) {
	if url == "" {
		return false, "URL 为空"
	}
	if strings.ContainsAny(url, "\r\n\t ") {
		return false, "URL 包含非法空白或换行符"
	}
	u, reason := pyURLSplit(url)
	if reason != "" {
		return false, reason
	}
	if strings.ToLower(u.scheme) != "https" {
		scheme := u.scheme
		if scheme == "" {
			scheme = "(empty)"
		}
		return false, "仅允许 https 协议，拒绝: " + scheme
	}
	if u.hasUser || u.hasPass {
		return false, "禁止在 URL 中嵌入账号或密码（userinfo）"
	}
	if !allowedGitHubHosts[u.host] {
		host := u.host
		if host == "" {
			host = "(empty)"
		}
		return false, "域名不在白名单内（拒绝跨域发送 PAT）: " + host
	}
	if u.hasPort && u.port != 443 {
		return false, fmt.Sprintf("禁止异常端口（仅允许默认 443）: %d", u.port)
	}
	if u.path == "" || u.path == "/" {
		return false, "URL 缺少有效资源路径"
	}
	return true, "ok"
}

var allowedClassicalRuleTypes = map[string]bool{
	"DOMAIN": true, "DOMAIN-SUFFIX": true, "DOMAIN-KEYWORD": true,
	"DOMAIN-REGEX": true, "IP-CIDR": true, "IP-CIDR6": true, "IP-ASN": true,
	"DST-PORT": true, "SRC-PORT": true, "PROCESS-NAME": true,
	"AND": true, "OR": true, "NOT": true,
}

// ValidateClassicalRule mirrors validate_classical_rule.
func ValidateClassicalRule(rule string) (bool, string) {
	r := pyStrip(rule)
	if r == "" {
		return false, "空规则"
	}
	if strings.ContainsAny(r, "\r\n") {
		return false, "包含换行符"
	}
	rawParts := strings.Split(r, ",")
	parts := make([]string, len(rawParts))
	for i, p := range rawParts {
		parts[i] = pyStrip(p)
	}
	rtype := strings.ToUpper(parts[0])
	if rtype == "MATCH" {
		return false, "禁止在私有规则集中注入 MATCH 兜底规则"
	}
	if !allowedClassicalRuleTypes[rtype] {
		return false, "不支持的规则类型: " + rtype
	}
	if len(parts) < 2 || parts[1] == "" {
		return false, "规则缺少匹配值: " + r
	}
	if rtype == "IP-CIDR" || rtype == "IP-CIDR6" {
		if !validPythonNetwork(parts[1]) {
			return false, "非法 CIDR 网段: " + parts[1]
		}
	}
	return true, "ok"
}

// validPythonNetwork mirrors ipaddress.ip_network(value, strict=False).
func validPythonNetwork(s string) bool {
	addrPart, bitsPart, hasBits := strings.Cut(s, "/")
	addr, err := netip.ParseAddr(strings.TrimSpace(addrPart))
	if err != nil || addr.Zone() != "" {
		return false
	}
	total := 32
	if addr.Is6() {
		total = 128
	}
	if !hasBits {
		return true
	}
	bits := 0
	if isASCIIDigits(bitsPart) {
		n, err := strconv.Atoi(bitsPart)
		if err != nil || n > total {
			return false
		}
		bits = n
	} else {
		// Dotted IPv4 netmask, e.g. 255.255.255.0 (accepted by Python).
		if addr.Is6() {
			return false
		}
		mask, err := netip.ParseAddr(bitsPart)
		if err != nil || !mask.Is4() {
			return false
		}
		b := mask.As4()
		bits = 0
		seenZero := false
		for _, octet := range b {
			for bit := 7; bit >= 0; bit-- {
				set := octet&(1<<uint(bit)) != 0
				if set {
					if seenZero {
						return false
					}
					bits++
				} else {
					seenZero = true
				}
			}
		}
	}
	return bits >= 0 && bits <= total
}

func isASCIIDigits(s string) bool {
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

// ValidateBindAddr mirrors validate_bind_addr.
func ValidateBindAddr(addr string, allowPort bool) (bool, string) {
	addr = pyStrip(addr)
	if addr == "" {
		return false, "监听地址为空"
	}
	var hostPart, portPart string
	if allowPort {
		if !strings.Contains(addr, ":") {
			return false, "必须包含端口（host:port）: " + addr
		}
		idx := strings.LastIndex(addr, ":")
		hostPart, portPart = addr[:idx], addr[idx+1:]
		hostPart = strings.Trim(hostPart, "[]")
		if !isASCIIDigits(portPart) {
			return false, "端口非法: " + portPart
		}
		n, ok := parseASCIIToInt(portPart)
		if !ok || n < 1 || n > 65535 {
			return false, "端口非法: " + portPart
		}
	} else {
		hostPart = strings.Trim(addr, "[]")
	}
	switch hostPart {
	case "0.0.0.0", "*", "::":
		return false, fmt.Sprintf("禁止绑定通配地址（%s），请使用 127.0.0.1 或显式可信私有 LAN IP", hostPart)
	}
	if hostPart == "localhost" {
		return true, "ok"
	}
	ip, err := netip.ParseAddr(hostPart)
	if err != nil {
		return false, "无效 IP 地址: " + hostPart
	}
	if ip.Zone() != "" {
		ip = ip.WithZone("")
	}
	if ip.IsLoopback() || pythonIsPrivate(ip) {
		return true, "ok"
	}
	return false, "禁止绑定公网 IP 地址: " + hostPart
}

// pythonIsPrivate mirrors ipaddress .is_private for Python 3.12.
func pythonIsPrivate(ip netip.Addr) bool {
	if ip.Is4() || ip.Is4In6() {
		v4 := ip
		if ip.Is4In6() {
			v4 = ip.Unmap()
		}
		for _, p := range ipv4PrivatePrefixes {
			if p.Contains(v4) {
				return true
			}
		}
		return false
	}
	if ip.IsLoopback() { // ::1
		return true
	}
	if ip.IsUnspecified() { // ::
		return true
	}
	for _, p := range ipv6PrivatePrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

var ipv4PrivatePrefixes = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	"255.255.255.255/32",
)

var ipv6PrivatePrefixes = mustPrefixes(
	"fc00::/7", "fe80::/10", "2001:db8::/32",
)

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			panic(err)
		}
		out = append(out, p)
	}
	return out
}

// writef appends formatted output without using fmt.Fprint* (stdout/stderr
// I/O is contractually confined to internal/surface by arch_test).
func writef(b *strings.Builder, format string, args ...any) {
	b.WriteString(fmt.Sprintf(format, args...))
}
