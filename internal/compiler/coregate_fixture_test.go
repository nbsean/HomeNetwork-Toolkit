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
	doc["self_nodes"] = append(doc["self_nodes"].([]any)[:1:1], hy)
	doc["self_pools"] = []any{map[string]any{"id": "main", "members": []any{"hk1", "hy1"}}, map[string]any{"id": "ai", "members": []any{"hk1"}}}
}
