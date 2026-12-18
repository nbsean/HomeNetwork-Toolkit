package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestURLHostParity(t *testing.T) {
	cases := map[string]string{
		"https://Example.COM/x?y=1":            "example.com",
		"https://user:pw@api.github.com:443/x": "api.github.com",
		"https://[::1]:8080/x":                 "::1",
		"HTTPS://API.GITHUB.COM/x":             "api.github.com",
		"//host/path":                          "host",
		"no-scheme-here":                       "www.gstatic.com",
		"https:///nohost":                      "www.gstatic.com",
	}
	// PR-G4 C5: the url-host __engine wrapper is removed; the same contract is
	// asserted on the native URLHost used by the probe.
	for in, want := range cases {
		got, ok := URLHost(in)
		if !ok || got != want {
			t.Fatalf("URLHost(%q) = (%q, %v), want %q", in, got, ok, want)
		}
	}
	if got, ok := URLHost("https://[::1/x"); ok {
		t.Fatalf("malformed ipv6 host must fail: %q", got)
	}
}

func TestURLEncodeParity(t *testing.T) {
	cases := map[string]string{
		"abc-_.~":     "abc-_.~",
		"a b":         "a%20b",
		"自建 中转":       "%E8%87%AA%E5%BB%BA%20%E4%B8%AD%E8%BD%AC",
		"a/b?c=d&e=f": "a%2Fb%3Fc%3Dd%26e%3Df",
	}
	for in, want := range cases {
		if got := URLQuote(in); got != want {
			t.Fatalf("URLQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClassifyHostParity(t *testing.T) {
	cases := []struct{ in, class, connect string }{
		{"", "wildcard", "127.0.0.1"},
		{"*", "wildcard", "127.0.0.1"},
		{"0.0.0.0", "wildcard", "127.0.0.1"},
		{"::", "wildcard", "[::1]"},
		{"localhost", "loopback", "127.0.0.1"},
		{"127.0.0.1", "loopback", "127.0.0.1"},
		{"192.168.1.1", "private", "192.168.1.1"},
		{"100.64.0.1", "private", "100.64.0.1"},
		{"172.16.5.4", "private", "172.16.5.4"},
		{"203.0.113.9", "public", ""},
		{"[::1]", "loopback", "[::1]"},
		{"[fd00::1]", "private", "[fd00::1]"},
		{"[fe80::1]", "private", "[fe80::1]"},
		{"[2001:db8::1]", "public", ""},
		{"::ffff:127.0.0.1", "public", ""},
		{"[::ffff:192.168.0.1]", "public", ""},
		{"[fe80::1%eth0]", "private", "[fe80::1%eth0]"},
		{"fe80::1%a%b", "invalid", ""},
		{"[127.0.0.1]", "invalid", ""},
		{"127.0.0.1%eth0", "invalid", ""},
		{"010.0.0.1", "invalid", ""},
		{"00000::1", "invalid", ""},
		{"bad[host]", "invalid", ""},
		{"300.1.1.1", "invalid", ""},
	}
	for _, tc := range cases {
		class, conn := classifyHost(tc.in)
		if class != tc.class || conn != tc.connect {
			t.Fatalf("classifyHost(%q) = (%q,%q), want (%q,%q)", tc.in, class, conn, tc.class, tc.connect)
		}
	}
}

func TestResolveEndpointsContract(t *testing.T) {
	work := t.TempDir()
	writeCfg := func(name, body string) string {
		p := filepath.Join(work, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// PR-G4 C5: the 13-line resolve-endpoints __engine wrapper is removed;
	// the same fields and error tokens are asserted on the native API.
	ok := writeCfg("ok.yaml", "external-controller: 127.0.0.1:9090\nmixed-port: 7890\nbind-address: 0.0.0.0\nsecret: s3cr3t\n")
	ep, reason := ResolveEndpoints(ok)
	if reason != "" {
		t.Fatalf("ok config failed: %q", reason)
	}
	if ep.CtrlCfg != "127.0.0.1:9090" || ep.CtrlWildcard || ep.MixedPort != 7890 || ep.Secret != "s3cr3t" {
		t.Fatalf("field values = %+v", ep)
	}

	for name, tc := range map[string]struct{ body, want string }{
		"wild.yaml":    {"external-controller: 0.0.0.0:9090\nmixed-port: 7890\n", "wildcard_controller_without_secret"},
		"badport.yaml": {"external-controller: 127.0.0.1:70000\nmixed-port: 7890\n", "external_controller_port_invalid"},
		"badmp.yaml":   {"external-controller: 127.0.0.1:9090\nmixed-port: \"7890\"\n", "mixed_port_invalid"},
	} {
		if _, reason := ResolveEndpoints(writeCfg(name, tc.body)); reason != tc.want {
			t.Fatalf("%s: reason = %q, want %q", name, reason, tc.want)
		}
	}
	if _, reason := ResolveEndpoints(filepath.Join(work, "missing.yaml")); reason != "runtime_config_unreadable" {
		t.Fatalf("missing config = %q", reason)
	}
	if _, reason := ResolveEndpoints(writeCfg("bad.yaml", "a:\n\tb: 1\n")); reason == "" {
		t.Fatal("invalid yaml must fail")
	}
}
