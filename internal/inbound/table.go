package inbound

import (
	"net/url"
	"strings"
)

// proto is one row of the static protocol table: the Mihomo listener and
// proxy types, the stored credential fields (private_key is server-only),
// and the three text templates (listener body, client node body, URI).
// The URI scheme is kept apart from its template (joined at render time)
// so no proxy URI literal lives in the source tree.
//
// Template placeholders: {k} JSON-quoted value, {!k} raw value, {%k}
// URL-query-escaped value, {?k} JSON-quoted value whose whole line is
// dropped when empty, {*k} the line repeated for every item of list k.
type proto struct {
	name, ltype, ntype string
	fields             []string
	listener, node     string
	scheme, u          string
}

var protoTable = [...]proto{
	{"ss2022", "shadowsocks", "ss", []string{"cipher", "password"},
		"    cipher: {cipher}\n    password: {password}\n    udp: true\n",
		"    cipher: {cipher}\n    password: {password}\n    udp: true\n",
		"ss", "{%cipher}:{%password}@{!hp}#{%name}"},
	{"anytls", "anytls", "anytls", []string{"password"},
		"    users:\n      hn: {password}\n",
		"    password: {password}\n    udp: true\n    sni: {?sni}\n",
		"anytls", "{%password}@{!hp}?sni={%sni}#{%name}"},
	{"trojan", "trojan", "trojan", []string{"password"},
		"    users:\n      - username: \"hn\"\n        password: {password}\n",
		"    password: {password}\n    udp: true\n    sni: {?sni}\n",
		"trojan", "{%password}@{!hp}?security=tls&type=tcp&sni={%sni}#{%name}"},
	{"vless-reality", "vless", "vless", []string{"uuid", "private_key", "short_id"},
		"    users:\n      - username: \"hn\"\n        uuid: {uuid}\n        flow: {flow}\n    reality-config:\n      dest: {dest}\n" +
			"      private-key: {private_key}\n      short-id:\n        - {short_id}\n      server-names:\n        - {*sni}\n",
		"    uuid: {uuid}\n    flow: {flow}\n    udp: true\n    servername: {sni}\n    network: \"tcp\"\n    tls: true\n" +
			"    client-fingerprint: \"chrome\"\n    reality-opts:\n      public-key: {public_key}\n      short-id: {short_id}\n",
		"vless", "{!uuid}@{!hp}?encryption=none&flow={%flow}&security=reality&sni={%sni}&fp=chrome&pbk={%public_key}&sid={%short_id}&type=tcp#{%name}"},
	{"socks", "socks", "socks5", []string{"username", "password"},
		"    users:\n      - username: {username}\n        password: {password}\n    udp: true\n",
		"    username: {username}\n    password: {password}\n    udp: true\n",
		"socks5", "{%username}:{%password}@{!hp}#{%name}"},
	{"mixed", "mixed", "socks5", []string{"username", "password"},
		"    users:\n      - username: {username}\n        password: {password}\n    udp: true\n",
		"    username: {username}\n    password: {password}\n    udp: true\n",
		"socks5", "{%username}:{%password}@{!hp}#{%name}"},
}

// Shared template heads and tail.
const (
	listenerHead = "  - name: {name}\n    type: {!type}\n    port: {!port}\n    listen: {listen}\n    rule: {name}\n"
	certTail     = "    certificate: {?cert}\n    private-key: {?key}\n"
	nodeHead     = "  - name: {name}\n    type: {!type}\n    server: {server}\n    port: {!port}\n"
)

func protoOf(name string) *proto {
	for i := range protoTable {
		if protoTable[i].name == name {
			return &protoTable[i]
		}
	}
	return nil
}

// ssCiphers are the allowed SS2022 ciphers and their key lengths.
var ssCiphers = [...]struct {
	name string
	n    int
}{{"2022-blake3-aes-128-gcm", 16}, {"2022-blake3-aes-256-gcm", 32}, {"2022-blake3-chacha20-poly1305", 32}}

// SSKeyLen is the key length of an allowed SS2022 cipher (0 when not).
func SSKeyLen(cipher string) int {
	for _, c := range ssCiphers {
		if c.name == cipher {
			return c.n
		}
	}
	return 0
}

// expand renders a template with values v and lists.
func expand(tpl string, v map[string]string, lists map[string][]string) string {
	var w strings.Builder
	for _, ln := range strings.SplitAfter(tpl, "\n") {
		if i := strings.Index(ln, "{*"); i >= 0 {
			j := i + strings.IndexByte(ln[i:], '}')
			for _, s := range lists[ln[i+2:j]] {
				w.WriteString(ln[:i] + q(s) + ln[j+1:])
			}
			continue
		}
		if s, ok := fill(ln, v); ok {
			w.WriteString(s)
		}
	}
	return w.String()
}

func fill(s string, v map[string]string) (string, bool) {
	var w strings.Builder
	for {
		i := strings.IndexByte(s, '{')
		if i < 0 {
			return w.String() + s, true
		}
		j := i + strings.IndexByte(s[i:], '}')
		key, mode := s[i+1:j], byte(0)
		if strings.IndexByte("!?%", key[0]) >= 0 {
			key, mode = key[1:], key[0]
		}
		val := v[key]
		switch mode {
		case '?':
			if val == "" {
				return "", false
			}
			val = q(val)
		case '%':
			val = url.QueryEscape(val)
		case 0:
			val = q(val)
		}
		w.WriteString(s[:i] + val)
		s = s[j+1:]
	}
}
