package compiler

import (
	"strings"
	"testing"
)

// hy2Block is the emitted proxies entry of the fixture hysteria2 node.
func hy2Block(t *testing.T, text string) string {
	t.Helper()
	i := strings.Index(text, "    type: hysteria2\n")
	if i < 0 {
		t.Fatal("no hysteria2 proxy emitted")
	}
	start := strings.LastIndex(text[:i], "\n  - name: ") + 1
	end := strings.Index(text[i:], "\n  - ")
	if j := strings.Index(text[i:], "\nproxy-"); end < 0 || (j >= 0 && j < end) {
		end = j
	}
	return text[start : i+end+1]
}

func TestEmitHysteria2NodePinnedNoSkipCertVerify(t *testing.T) {
	doc := fixtureDoc()
	baseOnly(doc)
	text := string(mustCompile(t, mustV4(t, doc)).text)
	got := hy2Block(t, text)
	want := "  - name: \"JP-Self-Direct-hy1\"\n    type: hysteria2\n    server: \"203.0.113.30\"\n    port: 8443\n" +
		"    password: \"SynthHy2Pw-0001\"\n    alpn: [\"h3\"]\n    sni: \"www.example.net\"\n" +
		"    fingerprint: \"" + synthPin + "\"\n    up: \"50\"\n    down: \"200\"\n"
	if !strings.HasSuffix(got, want[strings.Index(want, "\n")+1:]) {
		t.Fatalf("hysteria2 proxy:\n%s\nwant body:\n%s", got, want)
	}
	if strings.Contains(got, "client-fingerprint") {
		t.Fatal("hysteria2 must not carry client-fingerprint")
	}
	for _, bad := range []string{"skip-cert-verify", "obfs", "insecure"} {
		if strings.Contains(text, bad) {
			t.Fatalf("output carries %s", bad)
		}
	}
	// hysteria2 is a base-core outbound: accepted for a v1.19.2 core.
	low := Env{CoreChecked: true, Core: "v1.19.2"}
	if _, err := CompileEnv(mustV4(t, doc), skeleton(t), low); err != nil {
		t.Fatalf("hysteria2 on v1.19.2: %v", ErrFindings(err))
	}
}

// The table-driven password-node body keeps anytls byte-identical
// (sni, client-fingerprint; no alpn / pin).
func TestEmitAnyTLSUnchangedByTable(t *testing.T) {
	text := string(mustCompile(t, mustV4(t, fixtureDoc())).text)
	i := strings.Index(text, "    type: anytls\n")
	if i < 0 {
		t.Fatal("no anytls proxy")
	}
	want := "    type: anytls\n    server: \"203.0.113.20\"\n    port: 8443\n    password: \"" + canaryPass + "\"\n    sni: \"www.example.org\"\n    dialer-proxy: "
	if !strings.HasPrefix(text[i:], want) {
		t.Fatalf("anytls body:\n%s", text[i:i+200])
	}
}
