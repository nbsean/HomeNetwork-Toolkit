package compiler

import (
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/inbound"
)

// TestWriteCoreCheckFixtures writes the synthetic configs the dual-core
// `mihomo -t` gate checks (scripts/g2-final-gates.sh gate 4). It only runs
// when HOMENET_CORE_FIXTURE_DIR is set; every credential is synthetic.
//
//	v4-plain.yaml            v4 main output, no listener (anytls outbound: v1.19.34)
//	v4-plain-base.yaml       v4 main output with base-core outbounds only
//	v4-selfhosted-base.yaml  B2 pure self-hosted (airports: 0), base-core outbounds
//	v4-wstls-base.yaml       v1.3 B2: + a vless-ws-tls node, transport ws (base core)
//	v4-wstls-xhttp.yaml      v1.3 B2: + a vless-ws-tls node, transport xhttp (v1.19.34)
//	v4-capin.yaml            v1.3 B3: the ws node + ca_sha256 as TLS fingerprint (v1.19.34)
//	v4-inbound-base.yaml     base-core outbounds + ss2022 / vless-reality listeners
//	v4-inbound-full.yaml     + trojan / anytls listeners (v1.19.34 only)
//	portable-<proto>.yaml    the clash_portable_yaml export of each listener
//	*.v1.19.2                the compile result with a v1.19.2 core ("refused:<codes>")
func TestWriteCoreCheckFixtures(t *testing.T) {
	out := os.Getenv("HOMENET_CORE_FIXTURE_DIR")
	if out == "" {
		t.Skip("HOMENET_CORE_FIXTURE_DIR not set")
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(out, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	router := Env{RouterAddrs: []netip.Prefix{netip.MustParsePrefix("192.168.1.1/32")}}
	low := router
	low.CoreChecked, low.Core = true, "v1.19.2"
	verdict := func(name string, md Mode) {
		_, err := CompileEnv(md, skeleton(t), low)
		res := "accepted"
		if err != nil {
			res = "refused:" + FailCodes(ErrFindings(err))
		}
		write(name+".v1.19.2", []byte(res+"\n"))
	}
	plain := mustV4(t, fixtureDoc())
	write("v4-plain.yaml", mustCompile(t, plain).text)
	verdict("v4-plain", plain)
	baseDoc := fixtureDoc()
	baseOnly(baseDoc)
	pb := mustV4(t, baseDoc)
	write("v4-plain-base.yaml", mustCompile(t, pb).text)
	verdict("v4-plain-base", pb)
	// B2: pure self-hosted (airports: 0), base-core outbounds only.
	sh := mustV4(t, selfHostedDoc())
	write("v4-selfhosted-base.yaml", mustCompile(t, sh).text)
	verdict("v4-selfhosted-base", sh)
	// v1.3 B2: vless-ws-tls over ws (both cores) and xhttp (v1.19.34 only).
	ws := mustV4(t, wstlsDoc("ws"))
	write("v4-wstls-base.yaml", mustCompile(t, ws).text)
	verdict("v4-wstls-base", ws)
	xh := mustV4(t, wstlsDoc("xhttp"))
	write("v4-wstls-xhttp.yaml", mustCompile(t, xh).text)
	verdict("v4-wstls-xhttp", xh)
	// v1.3 B3: the ws node with ca_sha256 as the TLS fingerprint (v1.19.34).
	ca := mustV4(t, wstlsDoc("ca"))
	write("v4-capin.yaml", mustCompile(t, ca).text)
	verdict("v4-capin", ca)
	base := inboundMode(t, "ss2022", "vless-reality")
	baseOnly(base.Intent.Doc)
	verdict("v4-inbound-base", base)
	v, err := CompileEnv(base, skeleton(t), router)
	if err != nil {
		t.Fatal(ErrFindings(err))
	}
	write("v4-inbound-base.yaml", v.text)
	full := inboundMode(t, "ss2022", "vless-reality", "trojan", "anytls")
	baseOnly(full.Intent.Doc)
	v, err = CompileEnv(full, skeleton(t), router)
	if err != nil {
		t.Fatal(ErrFindings(err))
	}
	write("v4-inbound-full.yaml", v.text)
	verdict("v4-inbound-full", full)
	for _, l := range inbound.Listeners(full.Intent.Doc) {
		b, err := inbound.Export(l, full.Vault, inbound.Target{Host: "home.example.com", Port: l.Port})
		if err != nil {
			t.Fatal(err)
		}
		write("portable-"+strings.ReplaceAll(l.Protocol, "-", "_")+".yaml", []byte(b.Portable))
	}
	// T-FLAKE-2: an offline synthetic GeoSite.dat for mihomo -t (moved to
	// the -d directory by g2-final-gates.sh), so no run downloads one.
	write("GeoSite.dat", synthGeoSite(t))
	// HY2-F1: the portable-*.yaml exports carry GEOIP,CN and no
	// geodata-mode, so mihomo (v1.19.2 and v1.19.34 component/geodata
	// InitGeoIP) opens the MMDB in its -d home (C.Path.MMDB: Country.mmdb,
	// geoip.db or geoip.metadb, default geoip.metadb) and downloads one when
	// it is absent or fails maxminddb.Open. A synthetic geoip.metadb placed
	// next to GeoSite.dat keeps those -t runs offline.
	write("geoip.metadb", synthGeoIP(t))
}

// synthGeoIPCIDRs are the only networks of the synthetic GeoIP database
// (RFC 5737 documentation ranges), all mapped to country "cn".
var synthGeoIPCIDRs = []string{"192.0.2.0/24", "203.0.113.0/24"}

// synthGeoIP encodes a minimal MaxMind DB (format 2.0): an IPv4 search tree
// with 24-bit records, a one-record data section holding the string "cn"
// and the metadata. database_type "Meta-geoip0" is the type of the
// MetaCubeX geoip.metadb mihomo downloads by default; mihomo's
// component/mmdb reader decodes such a record as a lowercase country code
// string. Synthetic data only; the bytes are deterministic.
func synthGeoIP(t *testing.T) []byte {
	const empty, data = -1, -2
	nodes := [][2]int{{empty, empty}}
	for _, c := range synthGeoIPCIDRs {
		p := netip.MustParsePrefix(c)
		ip := p.Addr().As4()
		n := 0
		for i := 0; i < p.Bits(); i++ {
			bit := ip[i/8] >> (7 - i%8) & 1
			if i == p.Bits()-1 {
				nodes[n][bit] = data
				break
			}
			if nodes[n][bit] == data {
				t.Fatalf("overlapping synthetic GeoIP CIDR %s", c)
			}
			if nodes[n][bit] == empty {
				nodes = append(nodes, [2]int{empty, empty})
				nodes[n][bit] = len(nodes) - 1
			}
			n = nodes[n][bit]
		}
	}
	count := len(nodes)
	var db []byte
	for _, nd := range nodes {
		for _, r := range nd {
			switch r {
			case empty:
				r = count // no data
			case data:
				r = count + 16 // data section offset 0
			}
			db = append(db, byte(r>>16), byte(r>>8), byte(r))
		}
	}
	db = append(db, make([]byte, 16)...) // data section separator
	db = append(db, mmdbStr("cn")...)
	db = append(db, "\xab\xcd\xefMaxMind.com"...)
	meta := []struct {
		k string
		v []byte
	}{
		{"binary_format_major_version", mmdbUint(5, 2)},
		{"binary_format_minor_version", mmdbUint(5, 0)},
		{"build_epoch", mmdbUint(9, 1700000000)},
		{"database_type", mmdbStr("Meta-geoip0")},
		{"description", append([]byte{7<<5 | 1}, append(mmdbStr("en"), mmdbStr("HomeNet synthetic test GeoIP, not real data")...)...)},
		{"ip_version", mmdbUint(5, 4)},
		{"node_count", mmdbUint(6, uint64(count))},
		{"record_size", mmdbUint(5, 24)},
	}
	db = append(db, 7<<5|byte(len(meta)))
	for _, m := range meta {
		db = append(db, mmdbStr(m.k)...)
		db = append(db, m.v...)
	}
	return db
}

// mmdbStr encodes a MaxMind DB UTF-8 string (type 2), length < 285.
func mmdbStr(s string) []byte {
	if len(s) < 29 {
		return append([]byte{2<<5 | byte(len(s))}, s...)
	}
	return append([]byte{2<<5 | 29, byte(len(s) - 29)}, s...)
}

// mmdbUint encodes an unsigned MaxMind DB integer of type typ (5 uint16,
// 6 uint32, 9 uint64 = extended type) in minimal big-endian bytes.
func mmdbUint(typ byte, v uint64) []byte {
	var b []byte
	for ; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	if typ <= 7 {
		return append([]byte{typ<<5 | byte(len(b))}, b...)
	}
	return append([]byte{byte(len(b)), typ - 7}, b...)
}

// TestSynthGeoIPLooksUpCN walks the synthetic database's search tree the
// way a MaxMind DB reader does: both ends of every synthetic CIDR resolve
// to the "cn" record, addresses outside them resolve to no data, and the
// metadata marker and the declared type are where a reader looks for them.
func TestSynthGeoIPLooksUpCN(t *testing.T) {
	db := synthGeoIP(t)
	marker := "\xab\xcd\xefMaxMind.com"
	mi := strings.LastIndex(string(db), marker)
	if mi < 0 || !strings.Contains(string(db[mi:]), "\x4bMeta-geoip0") {
		t.Fatal("metadata marker or database_type Meta-geoip0 missing")
	}
	// node_count = (data section start - 16) / 6 with 24-bit records.
	sep := mi - len(mmdbStr("cn")) - 16
	if sep <= 0 || sep%6 != 0 || string(db[sep:sep+16]) != string(make([]byte, 16)) {
		t.Fatalf("bad search tree / separator layout (separator at %d)", sep)
	}
	count := sep / 6
	lookup := func(a string) []byte {
		ip := netip.MustParseAddr(a).As4()
		n := 0
		for i := 0; i < 32 && n < count; i++ {
			o := n*6 + 3*int(ip[i/8]>>(7-i%8)&1)
			n = int(db[o])<<16 | int(db[o+1])<<8 | int(db[o+2])
		}
		if n == count {
			return nil // no data
		}
		if n < count+16 || n-count >= mi-sep {
			t.Fatalf("%s: lookup did not end in a data record (%d)", a, n)
		}
		off := sep + n - count // data section starts at sep+16, record offset n-count-16
		return db[off : off+int(db[off]&0x1f)+1]
	}
	for _, c := range synthGeoIPCIDRs {
		p := netip.MustParsePrefix(c)
		last := p.Addr().As4()
		last[3] = 0xff
		for _, a := range []string{p.Addr().String(), netip.AddrFrom4(last).String()} {
			if got := lookup(a); string(got) != "\x42cn" {
				t.Fatalf("%s: got record %q, want string cn", a, got)
			}
		}
	}
	for _, a := range []string{"192.0.3.1", "203.0.112.255", "8.8.8.8", "0.0.0.0", "255.255.255.255"} {
		if got := lookup(a); got != nil {
			t.Fatalf("%s outside the synthetic CIDRs resolved to %q", a, got)
		}
	}
}

// synthGeoSite encodes a minimal v2ray GeoSiteList protobuf (field numbers
// of mihomo component/geodata/router/config.proto) holding CN (loaded by
// mihomo's GeoSite.dat Verify) and every list a static GEOSITE rule uses;
// each "@attr" becomes a boolean attribute of the list's one domain entry,
// so the attribute filter really matches. Synthetic domains only.
func synthGeoSite(t *testing.T) []byte {
	lists := map[string]map[string]bool{"cn": {}}
	for _, r := range staticRules {
		rest, ok := strings.CutPrefix(r.text, "GEOSITE,")
		if !ok {
			continue
		}
		parts := strings.Split(strings.Split(rest, ",")[0], "@")
		if lists[parts[0]] == nil {
			lists[parts[0]] = map[string]bool{}
		}
		for _, a := range parts[1:] {
			lists[parts[0]][a] = true
		}
	}
	if len(lists) < 2 {
		t.Fatal("no static GEOSITE rule found")
	}
	field := func(n byte, b []byte) []byte { // length-delimited field n
		out := []byte{n<<3 | 2}
		for v := len(b); ; v >>= 7 {
			if v < 0x80 {
				out = append(out, byte(v))
				break
			}
			out = append(out, byte(v)|0x80)
		}
		return append(out, b...)
	}
	names := make([]string, 0, len(lists))
	for n := range lists {
		names = append(names, n)
	}
	sort.Strings(names)
	var dat []byte
	for _, n := range names {
		dom := append([]byte{1<<3 | 0, 2}, field(2, []byte(n+".synthetic.invalid"))...) // type Domain, value
		attrs := make([]string, 0, len(lists[n]))
		for a := range lists[n] {
			attrs = append(attrs, a)
		}
		sort.Strings(attrs)
		for _, a := range attrs {
			dom = append(dom, field(3, append(field(1, []byte(a)), 2<<3|0, 1))...) // attribute{key, bool_value: true}
		}
		dat = append(dat, field(1, append(field(1, []byte(strings.ToUpper(n))), field(2, dom)...))...)
	}
	return dat
}

// baseOnly keeps the base-core outbounds: the vless-reality self node plus
// a hysteria2 self node (pinned fingerprint, no skip-cert-verify), so
// mihomo -t covers hysteria2 on both v1.19.2 and v1.19.34.
func baseOnly(doc map[string]any) {
	hy := map[string]any{"id": "hy1", "region": "JP", "node_ref": "node_hy2", "mode": "direct", "via": nil}
	// v2.2.0: the Reality node without the ML-KEM key share stays on the base core
	hk := map[string]any{"id": "hk1", "region": "HK", "node_ref": "node_hk_old", "mode": "direct", "via": nil}
	doc["self_nodes"] = []any{hk, hy}
	doc["self_pools"] = []any{map[string]any{"id": "main", "members": []any{"hk1", "hy1"}}, map[string]any{"id": "ai", "members": []any{"hk1"}}}
}
