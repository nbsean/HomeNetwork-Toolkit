package inbound

import (
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Synthetic values only. canaryKey is a synthetic PEM private key body and
// every generated Reality private key is treated as a canary as well.

const certPEM = "-----BEGIN CERTIFICATE-----\nQ0VSVFNZTlRIRVRJQ0NFUlRTWU5USEVUSUM=\n-----END CERTIFICATE-----\n"

func canaryKeyPEM() string {
	return "-----BEGIN " + "PRIVATE KEY-----\nQ0FOQVJZS0VZQk9EWXN5bnRoZXRpY19rZXlfY2FuYXJ5MDAx\n-----END " + "PRIVATE KEY-----\n"
}

const canaryKeyLine = "Q0FOQVJZS0VZQk9EWXN5bnRoZXRpY19rZXlfY2FuYXJ5MDAx"

func store(t *testing.T, protos ...string) (*vault.Store, map[string]map[string]string) {
	t.Helper()
	st := vault.New()
	creds := map[string]map[string]string{}
	for _, p := range protos {
		f, err := Generate(p, "")
		if err != nil {
			t.Fatal(err)
		}
		ref := "c_" + strings.ReplaceAll(p, "-", "_")
		creds[ref] = f
		st.Put(ref, vault.Cred{Type: vault.TypeInboundCred, Fields: f}, "t")
	}
	st.Put("cert", vault.Cred{Type: vault.TypePEMPair, Fields: map[string]string{"cert": certPEM, "key": canaryKeyPEM()}}, "t")
	st.Put("ep", vault.Cred{Type: vault.TypeEndpoint, Fields: map[string]string{"host": "home.example.com", "external_port": "40443"}}, "t")
	return st, creds
}

func listener(id, proto string) Listener {
	l := Listener{ID: id, Mode: "public", Protocol: proto, Listen: "0.0.0.0", Port: 18443, Route: "split_isolated",
		CredRef: "c_" + strings.ReplaceAll(proto, "-", "_"), EndpointRef: "ep"}
	if proto == "trojan" || proto == "anytls" {
		l.CertRef = "cert"
	}
	if proto == "vless-reality" {
		l.Dest, l.SNI = defaultRealityDest, []string{defaultRealitySNI, "www.icloud.com"}
	}
	if proto == "socks" || proto == "mixed" {
		l.Mode, l.Listen = "local", "127.0.0.1"
	}
	return l
}

func TestGenerateKeyShapes(t *testing.T) {
	for _, c := range []struct{ proto, cipher string }{{"ss2022", ""}, {"ss2022", "2022-blake3-aes-256-gcm"},
		{"ss2022", "2022-blake3-chacha20-poly1305"}, {"anytls", ""}, {"trojan", ""}, {"socks", ""}, {"mixed", ""}, {"vless-reality", ""}} {
		f, err := Generate(c.proto, c.cipher)
		if err != nil {
			t.Fatalf("%s: %v", c.proto, err)
		}
		switch c.proto {
		case "ss2022":
			k, _ := base64.StdEncoding.DecodeString(f["password"])
			if want := SSKeyLen(f["cipher"]); len(k) != want || (c.cipher == "" && f["cipher"] != DefaultSSCipher) {
				t.Fatalf("ss2022 key %d for %s", len(k), f["cipher"])
			}
		case "anytls", "trojan":
			if k, err := base64.RawURLEncoding.DecodeString(f["password"]); err != nil || len(k) != 32 {
				t.Fatal("password must be 32 B base64url")
			}
		case "socks", "mixed":
			k, _ := base64.RawURLEncoding.DecodeString(f["password"])
			if !strings.HasPrefix(f["username"], "hn_") || len(f["username"]) != 11 || len(k) != 32 {
				t.Fatalf("socks user %q", f["username"])
			}
		case "vless-reality":
			if len(f["short_id"]) != 8 || f["uuid"][14] != '4' || !strings.ContainsAny(f["uuid"][19:20], "89ab") {
				t.Fatalf("reality %v", f["short_id"])
			}
			if _, err := RealityPublic(f["private_key"]); err != nil {
				t.Fatal(err)
			}
		}
	}
	a, _ := Generate("trojan", "")
	b, _ := Generate("trojan", "")
	if a["password"] == b["password"] {
		t.Fatal("keys must be random")
	}
}

func TestGenerateRejectsNon2022CipherAndUnknownProtocol(t *testing.T) {
	for _, c := range []struct{ proto, cipher string }{{"ss2022", "aes-256-gcm"}, {"ss2022", "chacha20-ietf-poly1305"},
		{"ss2022", "none"}, {"trojan", "2022-blake3-aes-128-gcm"}, {"http", ""}, {"vmess", ""}} {
		if _, err := Generate(c.proto, c.cipher); err == nil {
			t.Errorf("%s/%s accepted", c.proto, c.cipher)
		}
	}
}

func TestRealityPublicMatchesX25519Vector(t *testing.T) {
	// RFC 7748 section 6.1 (Alice).
	priv, _ := hexBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	pub, err := RealityPublic(base64.RawURLEncoding.EncodeToString(priv))
	want, _ := hexBytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	if err != nil || pub != base64.RawURLEncoding.EncodeToString(want) {
		t.Fatalf("derived %s", pub)
	}
	if _, err := RealityPublic("!!"); err == nil {
		t.Fatal("bad private key accepted")
	}
}

func hexBytes(s string) ([]byte, bool) {
	b := make([]byte, len(s)/2)
	for i := range b {
		var v byte
		for _, c := range s[2*i : 2*i+2] {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= byte(c - '0')
			default:
				v |= byte(c-'a') + 10
			}
		}
		b[i] = v
	}
	return b, true
}

var router = []netip.Prefix{netip.MustParsePrefix("192.168.1.1/32"), netip.MustParsePrefix("fd00::1/128")}

func TestIsolationPrefixOrderAndNoResolve(t *testing.T) {
	got := Prefix(router, []string{"192.168.1.0/24"})
	want := []string{
		"IP-CIDR,192.168.1.1/32,REJECT", "IP-CIDR6,fd00::1/128,REJECT", "IP-CIDR,127.0.0.0/8,REJECT", "IP-CIDR6,::1/128,REJECT",
		"IP-CIDR,192.168.1.0/24,DIRECT,no-resolve",
		"IP-CIDR,10.0.0.0/8,REJECT,no-resolve", "IP-CIDR,172.16.0.0/12,REJECT,no-resolve", "IP-CIDR,192.168.0.0/16,REJECT,no-resolve",
		"IP-CIDR,100.64.0.0/10,REJECT,no-resolve", "IP-CIDR,169.254.0.0/16,REJECT,no-resolve", "IP-CIDR6,fc00::/7,REJECT,no-resolve",
		"IP-CIDR6,fe80::/10,REJECT,no-resolve",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("prefix:\n%s", strings.Join(got, "\n"))
	}
	for _, r := range got[:4] {
		if strings.Contains(r, "no-resolve") {
			t.Fatal("segment 1 must not carry no-resolve (DNS rebinding guard)")
		}
	}
	main := []string{"DOMAIN,a.example,DIRECT", "MATCH,NO-MATCH"}
	if s := SubRules(Listener{Route: "split_isolated"}, router, nil, main); s[len(s)-1] != "MATCH,NO-MATCH" || s[len(s)-2] != main[0] {
		t.Fatalf("split tail %v", s[len(s)-2:])
	}
	if s := SubRules(Listener{Route: "home_direct"}, router, nil, main); s[len(s)-1] != "MATCH,DIRECT" || CheckSubRule(s) != nil {
		t.Fatalf("home tail %v", s[len(s)-1])
	}
}

func TestCheckSubRuleRejectsBrokenIsolation(t *testing.T) {
	ok := SubRules(Listener{Route: "home_direct"}, router, []string{"192.168.1.0/24"}, nil)
	if CheckSubRule(ok) != nil {
		t.Fatal("valid set refused")
	}
	bad := map[string][]string{
		"loopback no-resolve": replace(ok, "IP-CIDR,127.0.0.0/8,REJECT", "IP-CIDR,127.0.0.0/8,REJECT,no-resolve"),
		"segment 3 missing":   remove(ok, "IP-CIDR6,fe80::/10,REJECT,no-resolve"),
		"segment 3 resolve":   replace(ok, "IP-CIDR,10.0.0.0/8,REJECT,no-resolve", "IP-CIDR,10.0.0.0/8,REJECT"),
		"match first":         append([]string{"MATCH,DIRECT"}, ok...),
		"no match":            ok[:len(ok)-1],
		"loopback missing":    remove(ok, "IP-CIDR6,::1/128,REJECT"),
	}
	for name, rules := range bad {
		if CheckSubRule(rules) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func replace(in []string, a, b string) []string {
	out := append([]string{}, in...)
	for i := range out {
		if out[i] == a {
			out[i] = b
		}
	}
	return out
}

func remove(in []string, a string) []string {
	var out []string
	for _, x := range in {
		if x != a {
			out = append(out, x)
		}
	}
	return out
}

func TestBuildRefusesMissingRouterAddrsCertAndCred(t *testing.T) {
	st, _ := store(t, "trojan", "ss2022")
	if _, err := Build([]Listener{listener("t1", "trojan")}, st, nil, nil, []string{"MATCH,NO-MATCH"}); err != ErrRouterAddrs {
		t.Fatalf("no router addrs: %v", err)
	}
	l := listener("t1", "trojan")
	l.CertRef = "absent"
	if _, err := Build([]Listener{l}, st, router, nil, []string{"MATCH,NO-MATCH"}); err != ErrCert {
		t.Fatalf("missing cert_ref: %v", err)
	}
	l = listener("s1", "ss2022")
	l.CredRef = "c_trojan"
	if _, err := Build([]Listener{l}, st, router, nil, []string{"MATCH,NO-MATCH"}); err != ErrCred {
		t.Fatalf("wrong-protocol cred: %v", err)
	}
	l = listener("s1", "socks")
	l.Mode, l.Listen = "public", "0.0.0.0"
	if CheckListener(l) != ErrMode {
		t.Fatal("public socks accepted")
	}
	if b, err := Build([]Listener{listener("s1", "ss2022")}, st, router, nil, []string{"MATCH,NO-MATCH"}); err != nil ||
		strings.Contains(b.Text, "proxy:") || !strings.Contains(b.Text, `rule: "hn_in_s1"`) {
		t.Fatalf("listener text: %v\n%s", err, b.Text)
	}
}

func TestParseInterfaceDumpFixtures(t *testing.T) {
	cases := map[string][]string{
		"ipv4_only.json":         {"192.0.2.10/32", "192.168.1.1/32"},
		"dual_stack.json":        {"192.168.8.1/32", "2001:db8:1::5/128", "fd12:3456:789a::1/128"},
		"prefix_assignment.json": {"10.0.0.1/32", "2001:db8:100::1/128", "fd00:abcd::1/128"},
	}
	for name, want := range cases {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseInterfaceDump(b)
		var s []string
		for _, p := range got {
			s = append(s, p.String())
		}
		if err != nil || strings.Join(s, ",") != strings.Join(want, ",") {
			t.Fatalf("%s: %v %v", name, err, s)
		}
	}
}

func TestParseInterfaceDumpFailsClosed(t *testing.T) {
	for _, in := range []string{"", "not json", "{}", `{"interface":[]}`, `{"interface":[{"interface":"lan","up":false}]}`,
		`{"interface":[{"ipv4-address":[{"address":"999.1.1.1","mask":24}]}]}`,
		`{"interface":[{"ipv6-address":[{"address":"fe80::1%eth0","mask":64}]}]}`,
		`{"interface":[{"ipv4-address":[{"mask":24}]}]}`} {
		if p, err := ParseInterfaceDump([]byte(in)); err == nil {
			t.Errorf("%q accepted: %v", in, p)
		}
	}
	// An empty local-address (assignment not enabled) is skipped, not fatal.
	p, err := ParseInterfaceDump([]byte(`{"interface":[{"ipv4-address":[{"address":"192.168.1.1","mask":24}],"ipv6-prefix-assignment":[{"address":"2001:db8::","mask":64,"local-address":{}}]}]}`))
	if err != nil || len(p) != 1 {
		t.Fatalf("empty local-address: %v %v", err, p)
	}
}

func TestExportViewsNeverCarryServerPrivateKeys(t *testing.T) {
	protos := []string{"ss2022", "anytls", "trojan", "vless-reality", "socks", "mixed"}
	st, creds := store(t, protos...)
	for _, p := range protos {
		l := listener("x", p)
		tgt, err := ResolveTarget(l, st, "", 0)
		if err != nil || tgt.Host != "home.example.com" || tgt.Port != 40443 {
			t.Fatalf("%s target %v %v", p, tgt, err)
		}
		b, err := Export(l, st, tgt)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		all := b.URI + b.Node + b.Portable
		for k, v := range b.Client {
			all += k + v
		}
		secrets := ServerSecrets(l, st)
		if HasPrivate(all, secrets) || strings.Contains(all, canaryKeyLine) {
			t.Fatalf("%s: export carries a server private key", p)
		}
		if f := creds[l.CredRef]; f["private_key"] != "" {
			if strings.Contains(all, f["private_key"]) || b.Client["public_key"] == "" {
				t.Fatalf("%s: reality key handling", p)
			}
			if b.Client["sni"] != "www.apple.com" || !strings.Contains(b.URI, "sni=www.apple.com") {
				t.Fatalf("reality SNI must be server_names[0]: %s", b.URI)
			}
		}
		if !strings.Contains(b.Portable, "GEOIP,CN") || strings.Contains(b.Portable, "rule-providers") || b.Notice != Notice {
			t.Fatalf("%s portable", p)
		}
		scheme := map[string]string{"ss2022": "ss", "anytls": "anytls", "trojan": "trojan",
			"vless-reality": "vless", "socks": "socks5", "mixed": "socks5"}[p] + ":" + "//"
		if !strings.HasPrefix(b.URI, scheme) {
			t.Fatalf("%s uri %s", p, b.URI)
		}
	}
}

func TestHasPrivateDetectsMarkerAndSecretBytes(t *testing.T) {
	f, _ := Generate("vless-reality", "")
	pk := f["private_key"]
	raw, _ := base64.RawURLEncoding.DecodeString(pk)
	for _, s := range []string{"x " + "PRIVATE" + " KEY y", "a" + pk, base64.StdEncoding.EncodeToString(raw)} {
		if !HasPrivate(s, []string{pk}) {
			t.Errorf("missed %q", s)
		}
	}
	if HasPrivate("public only", []string{pk}) {
		t.Fatal("false positive")
	}
}

func TestResolveTargetOverrideAndInvalid(t *testing.T) {
	st, _ := store(t, "trojan")
	l := listener("t1", "trojan")
	if tg, err := ResolveTarget(l, st, "203.0.113.5", 2443); err != nil || tg.Host != "203.0.113.5" || tg.Port != 2443 {
		t.Fatalf("override %v %v", tg, err)
	}
	l.EndpointRef = ""
	for _, h := range []string{"", "bad host", "a\nb"} {
		if _, err := ResolveTarget(l, st, h, 0); err == nil {
			t.Errorf("host %q accepted", h)
		}
	}
}
