package vault

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Synthetic credentials only (reserved .invalid / documentation ranges).
const (
	testURL   = "https" + "://sub.example.invalid/api?k=CANARY0001"
	testToken = "nzp_" + "CANARYtoken0002abcdef"
	testUUID  = "11111111-2222-4333-" + "8444-555555555555"
	testPub   = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func strp(s string) *string { return &s }

func nodeFields() map[string]string {
	return map[string]string{"protocol": "vless-reality", "server": "198.51.100.7", "port": "443",
		"uuid": testUUID, "public_key": testPub, "sni": "www.example.invalid", "short_id": "0123", "flow": "xtls-rprx-vision"}
}

func wantCode(t *testing.T, errs ValidationErrors, path, code string) {
	t.Helper()
	for _, e := range errs {
		if e.Path == path && e.Code == code {
			return
		}
	}
	t.Fatalf("want %s/%s, got %v", path, code, errs)
}

func TestValidateAcceptsEveryWritableType(t *testing.T) {
	cases := []struct {
		typ    string
		value  *string
		fields map[string]string
	}{
		{TypeURL, strp(" " + testURL + " "), nil},
		{TypeToken, strp(testToken), nil},
		{TypeDomainList, strp("a.example.invalid\n+.b.example.invalid, C.example.invalid"), nil},
		{TypeNode, nil, nodeFields()},
		{TypeNode, nil, map[string]string{"protocol": "anytls", "server": "node.example.invalid", "port": "8443", "password": "pw"}},
		{TypeEndpoint, nil, map[string]string{"host": "home.example.invalid", "external_port": "8443"}},
		{TypeEndpoint, nil, map[string]string{"host": "2001:db8::1"}},
		{TypePEMPair, nil, map[string]string{"cert": pemBlock("CERTIFICATE"), "key": pemBlock("PRIVATE KEY")}},
	}
	for _, c := range cases {
		if _, errs := Validate(c.typ, c.value, c.fields); len(errs) != 0 {
			t.Errorf("%s: unexpected %v", c.typ, errs)
		}
	}
	c, _ := Validate(TypeDomainList, strp("A.example.invalid,b.example.invalid"), nil)
	if c.Value != "a.example.invalid\nb.example.invalid" {
		t.Fatalf("domain list not normalized: %q", c.Value)
	}
}

func pemBlock(typ string) string {
	return "-----BEGIN " + typ + "-----\nAAAA\n-----END " + typ + "-----\n"
}

func TestValidateRejectsInboundCredFromSecretSet(t *testing.T) {
	_, errs := Validate(TypeInboundCred, nil, map[string]string{"password": "x"})
	wantCode(t, errs, "type", CodeEnum)
	_, errs = Validate("ssh_key", strp("x"), nil)
	wantCode(t, errs, "type", CodeEnum)
}

func TestValidateRejectsInvalidURLs(t *testing.T) {
	bad := []string{"http" + "://a.example.invalid/x", "https" + "://user:pw@a.example.invalid/", "https" + "://a.example.invalid:0/",
		"https" + "://a.example.invalid:99999/", "https" + "://", "https" + "://bad_host!/", "https" + "://a b.invalid/",
		"https" + "://a.example.invalid/\x01", "ftp" + "://a.example.invalid", "https" + "://[::1/", "https" + "://a.example.invalid/" + strings.Repeat("x", MaxURLLen)}
	for i, u := range bad {
		if _, errs := Validate(TypeURL, strp(u), nil); len(errs) == 0 {
			t.Errorf("bad url #%d accepted", i)
		}
	}
	if _, errs := Validate(TypeURL, strp("https"+"://[2001:db8::1]:8443/p"), nil); len(errs) != 0 {
		t.Fatalf("ipv6 url refused: %v", errs)
	}
}

func TestValidateRejectsInvalidTokensAndDomainLists(t *testing.T) {
	for _, tok := range []string{"nzp_short", "ghp_" + strings.Repeat("a", 20), "nzp_" + strings.Repeat("a", 257), "nzp_ bad space here ok"} {
		_, errs := Validate(TypeToken, strp(tok), nil)
		wantCode(t, errs, "value", CodePattern)
	}
	_, errs := Validate(TypeDomainList, strp("a.invalid\na.invalid"), nil)
	wantCode(t, errs, "value", CodeDuplicate)
	_, errs = Validate(TypeDomainList, strp("-bad.invalid"), nil)
	wantCode(t, errs, "value", CodePattern)
	var many []string
	for i := 0; i < MaxDomainEntries+1; i++ {
		many = append(many, "d"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+string(rune('a'+i/26))+".invalid")
	}
	_, errs = Validate(TypeDomainList, strp(strings.Join(many, "\n")), nil)
	wantCode(t, errs, "value", CodeCount)
	_, errs = Validate(TypeDomainList, strp(" \n, "), nil)
	wantCode(t, errs, "value", CodeRequired)
}

func TestValidateRejectsMalformedNodes(t *testing.T) {
	f := nodeFields()
	f["extra"] = "x"
	_, errs := Validate(TypeNode, nil, f)
	wantCode(t, errs, "fields.extra", CodeUnknownKey)
	f = nodeFields()
	delete(f, "uuid")
	_, errs = Validate(TypeNode, nil, f)
	wantCode(t, errs, "fields.uuid", CodeRequired)
	f = nodeFields()
	f["port"], f["fingerprint"], f["flow"] = "70000", "netscape", "none"
	_, errs = Validate(TypeNode, nil, f)
	wantCode(t, errs, "fields.port", CodePattern)
	wantCode(t, errs, "fields.fingerprint", CodePattern)
	wantCode(t, errs, "fields.flow", CodePattern)
	f = nodeFields()
	f["password"] = "x" // vless has no password
	_, errs = Validate(TypeNode, nil, f)
	wantCode(t, errs, "fields.password", CodeUnknownKey)
	_, errs = Validate(TypeNode, nil, map[string]string{"protocol": "shadowsocksr"}) // v1.6.0: vmess is now a node protocol
	wantCode(t, errs, "fields.protocol", CodeEnum)
	_, errs = Validate(TypeNode, strp("x"), nodeFields())
	wantCode(t, errs, "value", CodeUnknownKey)
	_, errs = Validate(TypeNode, nil, nil)
	wantCode(t, errs, "fields", CodeRequired)
	// A key that is not an identifier is never echoed.
	f = nodeFields()
	f["CANARY key"] = "x"
	_, errs = Validate(TypeNode, nil, f)
	wantCode(t, errs, "fields.*", CodeUnknownKey)
}

// hy2Fields is a synthetic hysteria2 node (no real certificate behind the pin).
func hy2Fields() map[string]string {
	return map[string]string{"protocol": "hysteria2", "server": "hy2.example.invalid", "port": "8443", "password": "SynthHy2Pw-0001",
		"fingerprint": strings.Repeat("0123456789abcdef", 4), "sni": "www.example.com", "up": "50", "down": "200"}
}

func TestValidateAcceptsHysteria2Node(t *testing.T) {
	c, errs := Validate(TypeNode, nil, hy2Fields())
	if len(errs) > 0 || c.Fields["fingerprint"] != strings.Repeat("0123456789abcdef", 4) {
		t.Fatalf("hysteria2 node: %v", errs)
	}
	f := hy2Fields()
	delete(f, "sni")
	delete(f, "up")
	delete(f, "down")
	if _, errs := Validate(TypeNode, nil, f); len(errs) > 0 {
		t.Fatalf("hysteria2 minimal node: %v", errs)
	}
}

// Review P2-3: an IPv6 literal with a zone is rejected as a host (node
// server and endpoint host); the unzoned forms stay valid.
func TestValidHostRejectsZonedIPv6(t *testing.T) {
	for _, h := range []string{"fe80::1%eth0", "fe80::1%1", "2001:db8::1%br-lan"} {
		if ValidHost(h) {
			t.Errorf("%q accepted", h)
		}
		f := hy2Fields()
		f["server"] = h
		if _, errs := Validate(TypeNode, nil, f); len(errs) != 1 || errs[0].Path != "fields.server" {
			t.Errorf("node server %q: %v", h, errs)
		}
	}
	for _, h := range []string{"fe80::1", "2001:db8::1", "198.51.100.9", "hy2.example.invalid"} {
		if !ValidHost(h) {
			t.Errorf("%q rejected", h)
		}
	}
}

// The hysteria2 field set is closed: no TLS bypass, no obfuscation, no
// port hopping, no private key; the pin is 64 lowercase hex digits only.
func TestValidateRejectsInvalidHysteria2Nodes(t *testing.T) {
	for _, k := range []string{"skip-cert-verify", "skip_cert_verify", "insecure", "obfs", "obfs-password", "obfs_password", "ports",
		"alpn", "private_key", "key", "cert", "ca", "uuid"} {
		f := hy2Fields()
		f[k] = "1"
		_, errs := Validate(TypeNode, nil, f)
		if len(errs) != 1 || errs[0].Code != CodeUnknownKey {
			t.Fatalf("%s: %v", k, errs)
		}
	}
	pin := strings.Repeat("0123456789abcdef", 4)
	colon := ""
	for i := 0; i < 64; i += 2 {
		colon += pin[i:i+2] + ":"
	}
	for _, fp := range []string{strings.ToUpper(pin), colon[:len(colon)-1], pin[:63], pin + "0", pin[:62] + "g0", "chrome", pin[:63] + "F"} {
		f := hy2Fields()
		f["fingerprint"] = fp
		_, errs := Validate(TypeNode, nil, f)
		wantCode(t, errs, "fields.fingerprint", CodePattern)
	}
	for _, k := range []string{"password", "fingerprint", "server", "port"} {
		f := hy2Fields()
		delete(f, k)
		_, errs := Validate(TypeNode, nil, f)
		wantCode(t, errs, "fields."+k, CodeRequired)
	}
	for _, v := range []string{"0", "-1", "65536", "050", "1.5", "50 Mbps", "x"} {
		f := hy2Fields()
		f["up"], f["down"] = v, v
		_, errs := Validate(TypeNode, nil, f)
		wantCode(t, errs, "fields.up", CodeRange)
		wantCode(t, errs, "fields.down", CodeRange)
	}
	f := hy2Fields()
	f["password"], f["sni"] = strings.Repeat("p", 257), "bad sni"
	_, errs := Validate(TypeNode, nil, f)
	wantCode(t, errs, "fields.password", CodePattern)
	wantCode(t, errs, "fields.sni", CodePattern)
}

// v1.3 B2: vless-ws-tls is a closed node field set (no TLS bypass).
func wstlsFields() map[string]string {
	return map[string]string{"protocol": "vless-ws-tls", "server": "edge.example.net", "port": "443",
		"uuid": strings.Join([]string{"0a1b2c3d", "4e5f", "4a6b", "8c7d", "9e0f1a2b3c4d"}, "-"), "host": "edge.example.net", "path": "/edge-a1", "transport": "ws", "fingerprint": "chrome"}
}

func TestValidateVLESSWSTLSNode(t *testing.T) {
	if _, errs := Validate(TypeNode, nil, wstlsFields()); len(errs) > 0 {
		t.Fatalf("vless-ws-tls node: %v", errs)
	}
	f := wstlsFields()
	f["transport"], f["path"], f["sni"] = "xhttp", "/", "tls.example.net"
	delete(f, "fingerprint")
	if _, errs := Validate(TypeNode, nil, f); len(errs) > 0 {
		t.Fatalf("vless-ws-tls xhttp node: %v", errs)
	}
	for _, k := range []string{"skip-cert-verify", "insecure", "flow", "public_key", "password", "alpn"} {
		f := wstlsFields()
		f[k] = "1"
		if _, errs := Validate(TypeNode, nil, f); len(errs) != 1 || errs[0].Code != CodeUnknownKey {
			t.Fatalf("%s: %v", k, errs)
		}
	}
	for k, bad := range map[string][]string{"transport": {"grpc", "WS", "tcp"}, "path": {"x", "/a b", "/a/../b", "//a", "/a?b", "/" + strings.Repeat("a", 64)},
		"host": {"a b", "a..b"}, "uuid": {"x"}} {
		for _, v := range bad {
			f := wstlsFields()
			f[k] = v
			if _, errs := Validate(TypeNode, nil, f); len(errs) != 1 || errs[0].Path != "fields."+k {
				t.Fatalf("%s=%q: %v", k, v, errs)
			}
		}
	}
	for _, k := range []string{"uuid", "host", "path", "transport", "server"} {
		f := wstlsFields()
		delete(f, k)
		_, errs := Validate(TypeNode, nil, f)
		wantCode(t, errs, "fields."+k, CodeRequired)
	}
}

// v1.3 B3: optional ca_sha256 (64 lowercase hex) on the TLS-verified node
// protocols only (vless-ws-tls, anytls); hysteria2 already pins its leaf in
// fingerprint and vless-reality has no certificate chain.
func TestValidateCASHA256(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	any := map[string]string{"protocol": "anytls", "server": "edge.example.net", "port": "443", "password": "synthetic-pw", "ca_sha256": pin}
	for _, f := range []map[string]string{wstlsFields(), any} {
		f["ca_sha256"] = pin
		if _, errs := Validate(TypeNode, nil, f); len(errs) > 0 {
			t.Fatalf("%s ca_sha256: %v", f["protocol"], errs)
		}
		for _, bad := range []string{strings.ToUpper(pin), pin[:62], "ab:" + pin[3:], pin + "0", "chrome"} {
			f["ca_sha256"] = bad
			if _, errs := Validate(TypeNode, nil, f); len(errs) != 1 || errs[0].Path != "fields.ca_sha256" || errs[0].Code != CodePattern {
				t.Fatalf("%s ca_sha256=%q: %v", f["protocol"], bad, errs)
			}
		}
	}
	hy := map[string]string{"protocol": "hysteria2", "server": "edge.example.net", "port": "443", "password": "synthetic-pw", "fingerprint": pin, "ca_sha256": pin}
	if _, errs := Validate(TypeNode, nil, hy); len(errs) != 1 || errs[0].Path != "fields.ca_sha256" || errs[0].Code != CodeUnknownKey {
		t.Fatalf("hysteria2 ca_sha256: %v", errs)
	}
	re := nodeFields()
	re["ca_sha256"] = pin
	if _, errs := Validate(TypeNode, nil, re); len(errs) != 1 || errs[0].Path != "fields.ca_sha256" || errs[0].Code != CodeUnknownKey {
		t.Fatalf("vless-reality ca_sha256: %v", errs)
	}
	if got := CAPinProtocols(); strings.Join(got, ",") != "anytls,vless-ws-tls" {
		t.Fatalf("CAPinProtocols %v", got)
	}
}

func TestValidateRejectsInvalidEndpointsAndPEM(t *testing.T) {
	for _, h := range []string{"https" + "://a.invalid", "user@a.invalid", "a b.invalid", "a.invalid\n", "a..invalid"} {
		_, errs := Validate(TypeEndpoint, nil, map[string]string{"host": h})
		if len(errs) == 0 {
			t.Errorf("bad endpoint host accepted (len %d)", len(h))
		}
	}
	_, errs := Validate(TypeEndpoint, nil, map[string]string{"host": "a.invalid", "external_port": "0"})
	wantCode(t, errs, "fields.external_port", CodeRange)
	_, errs = Validate(TypeEndpoint, nil, map[string]string{"host": "a.invalid", "port": "1"})
	wantCode(t, errs, "fields.port", CodeUnknownKey)
	_, errs = Validate(TypePEMPair, nil, map[string]string{"cert": pemBlock("PRIVATE KEY"), "key": pemBlock("CERTIFICATE")})
	wantCode(t, errs, "fields.cert", CodePattern)
	wantCode(t, errs, "fields.key", CodePattern)
	_, errs = Validate(TypePEMPair, nil, map[string]string{"cert": "garbage", "key": pemBlock("PRIVATE KEY") + pemBlock("PRIVATE KEY")})
	wantCode(t, errs, "fields.cert", CodePattern)
	wantCode(t, errs, "fields.key", CodePattern)
}

func TestMaskHostAndHostOf(t *testing.T) {
	cases := map[string]string{"a.b.example.invalid": "*.example.invalid", "example.invalid": "*.example.invalid",
		"198.51.100.1": "ip", "2001:db8::1": "ip", "": ""}
	for in, want := range cases {
		if got := MaskHost(in); got != want {
			t.Errorf("MaskHost(%q)=%q want %q", in, got, want)
		}
	}
	if h := HostOf(Cred{Type: TypeURL, Value: "https" + "://x.example.invalid:8443/p"}); h != "x.example.invalid" {
		t.Fatalf("HostOf url = %q", h)
	}
	if h := HostOf(Cred{Type: TypeURL, Value: "https" + "://[2001:db8::1]/p"}); h != "2001:db8::1" {
		t.Fatalf("HostOf v6 = %q", h)
	}
}

func filled(t *testing.T) *Store {
	t.Helper()
	s := New()
	add := func(ref, typ string, v *string, f map[string]string) {
		c, errs := Validate(typ, v, f)
		if len(errs) != 0 {
			t.Fatalf("%s: %v", ref, errs)
		}
		if err := s.Put(ref, c, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	add("sub_a", TypeURL, strp(testURL), nil)
	add("pat", TypeToken, strp(testToken), nil)
	add("node_a", TypeNode, nil, nodeFields())
	return s
}

func TestStoreRoundTripAndMetaNeverCarriesValues(t *testing.T) {
	dir := t.TempDir()
	s := filled(t)
	if err := Save(dir, s); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(Path(dir))
	if !strings.Contains(string(raw), `value: "`+testURL+`"`) {
		t.Fatalf("value must be a JSON double-quoted scalar")
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(Path(dir)); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode())
		}
	}
	back, err := Load(dir)
	if err != nil || !back.Present || back.Len() != 3 {
		t.Fatalf("reload: %v", err)
	}
	m1, _ := s.MetaOf("sub_a", nil)
	m2, _ := back.MetaOf("sub_a", nil)
	if m1.Fingerprint != m2.Fingerprint || len(m1.Fingerprint) != 8 || *m2.HostMasked != "*.example.invalid" {
		t.Fatalf("meta mismatch %+v %+v", m1, m2)
	}
	for _, m := range back.MetaList(map[string][]string{"pat": {"nezha.pat_ref"}}) {
		dump := m.Ref + m.Type + m.Fingerprint + m.UpdatedAt + strings.Join(m.InUseBy, ",")
		if m.HostMasked != nil {
			dump += *m.HostMasked
		}
		for _, canary := range []string{"CANARY", testUUID, testPub, "198.51.100.7"} {
			if strings.Contains(dump, canary) {
				t.Fatalf("meta leaks a credential for %s", m.Ref)
			}
		}
	}
}

func TestStoreDeleteMissingRejected(t *testing.T) {
	s := filled(t)
	if err := s.Delete("nope"); err != ErrNotFound {
		t.Fatalf("delete missing: %v", err)
	}
	if err := s.Delete("pat"); err != nil || s.Len() != 2 {
		t.Fatalf("delete: %v", err)
	}
	if err := s.Put("Bad-Ref", Cred{Type: TypeURL}, ""); err == nil {
		t.Fatal("bad ref name accepted")
	}
}

func TestDecodeRejectsMalformedStores(t *testing.T) {
	salt := `"` + strings.Repeat("A", 43) + `="`
	good := "schema_version: 1\nmeta:\n  salt: " + salt + "\nrefs:\n  a:\n    type: \"url\"\n    updated_at: \"x\"\n    value: \"v\"\n"
	if _, err := Decode([]byte(good)); err != nil {
		t.Fatalf("good store refused: %v", err)
	}
	bad := map[string]string{
		"unknown top":   good + "extra: 1\n",
		"no meta":       "schema_version: 1\nrefs: {}\n",
		"bad salt":      "schema_version: 1\nmeta:\n  salt: \"abc\"\n",
		"bad ref":       strings.Replace(good, "  a:", "  A-b:", 1),
		"unknown type":  strings.Replace(good, `"url"`, `"ssh"`, 1),
		"value+fields":  good + "    fields:\n      host: \"x\"\n",
		"fields on url": strings.Replace(good, `value: "v"`, "fields:\n      host: \"x\"", 1),
		"int value":     strings.Replace(good, `value: "v"`, "value: 5", 1),
		"alias":         "schema_version: 1\nmeta: &m\n  salt: " + salt + "\nrefs: *m\n",
		"two docs":      good + "---\nschema_version: 1\n",
		"dup key":       good + "schema_version: 1\n",
		"string schema": strings.Replace(good, "schema_version: 1", `schema_version: "1"`, 1),
		"unknown cred":  strings.Replace(good, `value: "v"`, "value: \"v\"\n    note: \"x\"", 1),
	}
	for name, doc := range bad {
		if _, err := Decode([]byte(doc)); err != ErrCorrupt {
			t.Errorf("%s: want ErrCorrupt, got %v", name, err)
		}
	}
	if _, err := Decode([]byte(strings.Replace(good, "schema_version: 1", "schema_version: 2", 1))); err != ErrSchemaUnsupported {
		t.Fatalf("schema 2: %v", err)
	}
}

func TestLoadRejectsOversizeAndSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(Path(dir), []byte(strings.Repeat("#", MaxFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err != ErrCorrupt {
		t.Fatalf("oversize: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir2 := t.TempDir()
	target := filepath.Join(dir2, "real")
	os.WriteFile(target, []byte("schema_version: 1\n"), 0o600)
	if err := os.Symlink(target, Path(dir2)); err != nil {
		t.Skip("symlink unsupported")
	}
	if _, err := Load(dir2); err != ErrCorrupt {
		t.Fatalf("symlink must be refused: %v", err)
	}
	if err := Save(dir2, filled(t)); err == nil {
		t.Fatal("save over a symlink must be refused")
	}
	if b, _ := os.ReadFile(target); string(b) != "schema_version: 1\n" {
		t.Fatal("symlink target was modified")
	}
}

func TestLoadMissingIsEmpty(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "absent"))
	if err != nil || s.Present || s.Len() != 0 || len(s.MetaList(nil)) != 0 {
		t.Fatalf("missing store: %v", err)
	}
}

func TestPATBoundaries(t *testing.T) {
	for _, n := range []int{15, 16, 256, 257} {
		tok := "nzp_" + strings.Repeat("a", n)
		_, errs := Validate(TypeToken, &tok, nil)
		want := n >= 16 && n <= 256
		if (len(errs) == 0) != want || ValidPAT([]byte(tok)) != want {
			t.Fatal(n)
		}
	}
}
