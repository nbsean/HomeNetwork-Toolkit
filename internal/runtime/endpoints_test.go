package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "a.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolveEndpointsLoopbackAndErrors(t *testing.T) {
	ctx := context.Background()
	p := ProbeEnv{Run: &fakeRunner{}, Look: func(string) string { return "" }}
	ep, e := p.ResolveEndpoints(ctx, writeCfg(t, "external-controller: 127.0.0.1:9090\nmixed-port: 7890\nsecret: abcdefgh\n"))
	if e != "" || ep.CtrlConnectHost != "127.0.0.1" || ep.CtrlPort != 9090 || ep.MixedPort != 7890 || ep.Secret != "abcdefgh" || ep.MixedConnectHost != "127.0.0.1" {
		t.Fatalf("loopback: %+v %q", ep, e)
	}
	cases := map[string]string{
		"mixed-port: 1\n": "external_controller_invalid",
		"external-controller: 127.0.0.1:99999\nmixed-port: 1\n":                            "external_controller_port_invalid",
		"external-controller: 8.8.8.8:9090\nmixed-port: 1\n":                               "external_controller_host_invalid",
		"external-controller: 127.0.0.1:9090\nmixed-port: 0\n":                             "mixed_port_invalid",
		"external-controller: 0.0.0.0:9090\nmixed-port: 1\n":                               "wildcard_controller_without_secret",
		"external-controller: 127.0.0.1:1\nmixed-port: 1\nauthentication: [\"nocolon\"]\n": "authentication_invalid",
		"- a\n": "yaml_invalid",
	}
	for body, want := range cases {
		if _, e := p.ResolveEndpoints(ctx, writeCfg(t, body)); e != want {
			t.Errorf("%q: got %q want %q", body, e, want)
		}
	}
	if _, e := p.ResolveEndpoints(ctx, filepath.Join(t.TempDir(), "missing")); e != "runtime_config_unreadable" {
		t.Errorf("missing: %q", e)
	}
}

func TestResolveEndpointsWildcardAndSecretsFallback(t *testing.T) {
	ctx := context.Background()
	sec := filepath.Join(t.TempDir(), "secrets.yaml")
	os.WriteFile(sec, []byte("controller_secret: \"from-secrets-file\"\n"), 0o600)
	p := ProbeEnv{Run: &fakeRunner{}, SecretsFile: sec, Look: func(string) string { return "" }}
	ep, e := p.ResolveEndpoints(ctx, writeCfg(t, "external-controller: 127.0.0.1:9090\nmixed-port: 7890\n"))
	if e != "" || ep.Secret != "from-secrets-file" {
		t.Fatalf("secrets fallback: %+v %q", ep, e)
	}
	ep, e = p.ResolveEndpoints(ctx, writeCfg(t, "external-controller: 0.0.0.0:9090\nmixed-port: 7890\nsecret: yaml-secret-1\n"))
	if e != "" || !ep.CtrlWildcard || ep.CtrlConnectHost != "127.0.0.1" || ep.Secret != "yaml-secret-1" {
		t.Fatalf("wildcard: %+v %q", ep, e)
	}
}

func TestResolveEndpointsUCIProxyAuth(t *testing.T) {
	ctx := context.Background()
	vals := map[string]string{
		"openclash.@authentication[0].enabled":  "1",
		"openclash.@authentication[0].username": "u1",
		"openclash.@authentication[0].password": "p1",
	}
	fr := &fakeRunner{h: map[string]func([]string, string) (string, int){
		"uci": func(a []string, _ string) (string, int) {
			if v, ok := vals[a[len(a)-1]]; ok {
				return v + "\n", 0
			}
			return "", 1
		},
	}}
	p := ProbeEnv{Run: fr, Look: func(n string) string { return "/sbin/" + n }}
	cfg := writeCfg(t, "external-controller: 127.0.0.1:9090\nmixed-port: 7890\n")
	ep, e := p.ResolveEndpoints(ctx, cfg)
	if e != "" || ep.ProxyAuth != "u1:p1" {
		t.Fatalf("uci auth: %+v %q", ep, e)
	}
	vals["openclash.@authentication[0].enabled"] = "0"
	if ep, _ := p.ResolveEndpoints(ctx, cfg); ep.ProxyAuth != "" {
		t.Fatal("disabled auth must be empty")
	}
	// YAML authentication wins; uci is not consulted.
	fr.calls = nil
	ep, _ = p.ResolveEndpoints(ctx, writeCfg(t, "external-controller: 127.0.0.1:9090\nmixed-port: 7890\nauthentication: [\"a:b\"]\n"))
	if ep.ProxyAuth != "a:b" || len(fr.calls) != 0 {
		t.Fatalf("yaml auth: %+v %v", ep, fr.calls)
	}
}

func TestLocalityHostError(t *testing.T) {
	l := localAddrs{ips: map[string]bool{}, iface: map[[2]string]bool{}, usable: true}
	l.add("192.168.1.1", "br-lan")
	l.add("fe80::1%br-lan", "br-lan")
	if e := l.hostError("192.168.1.1", "controller_host_not_local"); e != "" {
		t.Fatalf("local: %q", e)
	}
	if e := l.hostError("192.168.1.2", "controller_host_not_local"); e != "controller_host_not_local" {
		t.Fatalf("not local: %q", e)
	}
	if e := l.hostError("[fe80::1%br-lan]", "mixed_host_not_local"); e != "" {
		t.Fatalf("zone ok: %q", e)
	}
	if e := l.hostError("[fe80::1%wan]", "mixed_host_not_local"); e != "mixed_host_not_local" {
		t.Fatalf("zone mismatch: %q", e)
	}
}

func TestCollectLocalFromIPAndIfconfig(t *testing.T) {
	fr := &fakeRunner{h: map[string]func([]string, string) (string, int){
		"ip": func([]string, string) (string, int) {
			return "2: br-lan    inet 192.168.8.1/24 brd 192.168.8.255 scope global br-lan\n", 0
		},
	}}
	p := ProbeEnv{Run: fr}
	l := p.collectLocal(context.Background())
	if !l.usable || !l.ips["192.168.8.1"] || !l.iface[[2]string{"br-lan", "192.168.8.1"}] {
		t.Fatalf("ip source: %+v", l)
	}
	fr.h = map[string]func([]string, string) (string, int){
		"ifconfig": func([]string, string) (string, int) {
			return "eth0      Link encap:Ethernet\n          inet addr:10.9.8.7  Bcast:10.9.8.255\n", 0
		},
	}
	l = p.collectLocal(context.Background())
	if !l.ips["10.9.8.7"] || !l.iface[[2]string{"eth0", "10.9.8.7"}] {
		t.Fatalf("ifconfig fallback: %+v", l)
	}
	for _, c := range fr.calls {
		if strings.Contains(c.name, "sh") {
			t.Fatal("no shell")
		}
	}
}
