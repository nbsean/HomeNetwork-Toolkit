package compiler

import (
	"net/netip"
	"os"
	"path/filepath"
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
}

// baseOnly keeps only the vless-reality self node (base-core outbound).
func baseOnly(doc map[string]any) {
	doc["self_nodes"] = doc["self_nodes"].([]any)[:1]
	doc["self_pools"] = []any{map[string]any{"id": "main", "members": []any{"hk1"}}, map[string]any{"id": "ai", "members": []any{"hk1"}}}
}
