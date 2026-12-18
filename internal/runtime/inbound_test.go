package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// T-C V2-3: read-only collectors for the inbound block (fake runner; no
// device, no real ubus/uci).

type fakeRun struct {
	out   map[string]string
	code  map[string]int
	fail  map[string]bool
	calls []string
}

func (f *fakeRun) Run(_ context.Context, name string, args []string, _ []byte) ([]byte, []byte, int, error) {
	key := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, key)
	if f.fail[name] {
		return nil, nil, -1, errors.New("not found")
	}
	return []byte(f.out[name]), nil, f.code[name], nil
}

const dumpOK = `{"interface":[{"interface":"lan","up":true,"ipv4-address":[{"address":"192.168.1.1","mask":24}]}]}`

func TestPackedCoreVersionReuse(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "core")
	os.WriteFile(bin, []byte("a"), 0700)
	p := featureProbe{dir: dir, bin: bin, readOnly: true}
	run := &fakeRun{out: map[string]string{bin: "Mihomo Smart v1.2.3"}}
	check := func(v, s string, calls int) {
		t.Helper()
		a, b := p.version(context.Background(), run)
		if a != v || b != s || len(run.calls) != calls {
			t.Fatal(a, b, len(run.calls))
		}
	}
	check("v1.2.3", "yes", 1)
	p.readOnly = false
	check("v1.2.3", "yes", 2)
	check("v1.2.3", "yes", 2)
	os.WriteFile(bin, []byte("b"), 0700)
	run.out[bin] = ""
	check("", "", 3)
	run.out[bin] = "Mihomo alpha"
	check("", "no", 4)
	check("", "no", 4)
	data, err := os.ReadFile(filepath.Join(dir, "core-version"))
	if err != nil || !strings.HasSuffix(string(data), " no  alpha") {
		t.Fatal("missing sanitized alpha flavor")
	}
	os.WriteFile(filepath.Join(dir, "core-version"), []byte("malformed"), 0600)
	check("", "no", 5)
}
func TestProbeCacheFirstCLI(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "run")
	if probeCacheDir(dir, true) != "" {
		t.Fatal("unexpected cache")
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("dry-run wrote a directory")
	}
	if probeCacheDir(dir, false) != dir || probeCacheDir(dir, true) != dir {
		t.Fatal("cache not ready")
	}
	if st, err := os.Lstat(dir); err != nil || st.Mode().Perm() != 0700 {
		t.Fatal("unsafe permissions")
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if probeCacheDir(dir, false) != "" {
		t.Fatal("accepted writable cache")
	}
	link := filepath.Join(root, "alias")
	if os.Symlink(root, link) == nil && probeCacheDir(link, false) != "" {
		t.Fatal("followed symlink")
	}
}
func TestRouterAddrsFailClosed(t *testing.T) {
	for name, f := range map[string]*fakeRun{
		"ubus missing": {fail: map[string]bool{"ubus": true}},
		"ubus nonzero": {out: map[string]string{"ubus": dumpOK}, code: map[string]int{"ubus": 4}},
		"bad json":     {out: map[string]string{"ubus": "{"}},
		"no address":   {out: map[string]string{"ubus": `{"interface":[{"interface":"lan","up":false}]}`}},
	} {
		if p, err := RouterAddrs(context.Background(), f); err == nil {
			t.Errorf("%s: accepted %v", name, p)
		}
	}
	f := &fakeRun{out: map[string]string{"ubus": dumpOK}}
	p, err := RouterAddrs(context.Background(), f)
	if err != nil || len(p) != 1 || p[0].String() != "192.168.1.1/32" || f.calls[0] != "ubus call network.interface dump" {
		t.Fatalf("router addrs: %v %v %v", p, err, f.calls)
	}
}

func TestCoreVersionParsing(t *testing.T) {
	for out, want := range map[string]string{
		"Mihomo Meta v1.19.34 linux arm64 with go1.24.4 Mon Oct  6 2025\nUse tags: with_gvisor": "v1.19.34",
		"Mihomo Meta alpha-smart-gdaf3ad0 linux arm64":                                          "",
		"Mihomo Meta v1.019.7 linux amd64":                                                      "",
		"Mihomo Meta v1.99999999999999999999999.0 linux arm64":                                  "",
		"Mihomo Meta alpha-abc123 linux amd64":                                                  "", // no semver: CoreVersion stays "" (coreGate); flavor via ParseCoreVersion
		"":                                                                                      "",
	} {
		if got := CoreVersion(context.Background(), &fakeRun{out: map[string]string{"core": out}}, "core"); got != want {
			t.Errorf("%q -> %q", out, got)
		}
	}
	// PR-ENV-CHECK: the alpha build is no longer an anonymous unknown for env.
	if v, f := ParseCoreVersion([]byte("Mihomo Meta alpha-abc123 linux amd64")); v != "" || f != "alpha" {
		t.Fatalf("alpha flavor: %q %q", v, f)
	}
	if got := CoreVersion(context.Background(), &fakeRun{fail: map[string]bool{"core": true}}, "core"); got != "" {
		t.Fatal("failed -v must be unknown")
	}
}

const fwShow = `firewall.@zone[1]=zone
firewall.@zone[1].name='wan'
firewall.r1=rule
firewall.r1.src='wan'
firewall.r1.dest_port='20000'
firewall.r1.target='ACCEPT'
firewall.r2=rule
firewall.r2.src='wan'
firewall.r2.dest_port='20001 20005-20007'
firewall.r2.target='ACCEPT'
firewall.r2.enabled='0'
firewall.r3=redirect
firewall.r3.src='wan'
firewall.r3.src_dport='20002:20003'
firewall.r3.target='DNAT'
firewall.r4=rule
firewall.r4.src='lan'
firewall.r4.dest_port='20004'
firewall.r4.target='ACCEPT'
`

func TestWANPortsReadOnlyCheck(t *testing.T) {
	f := &fakeRun{out: map[string]string{"uci": fwShow}}
	closed, ok := WANPortsOpen(context.Background(), f, []int{20000, 20001, 20002, 20003, 20004})
	if !ok || len(closed) != 2 || closed[0] != 20001 || closed[1] != 20004 {
		t.Fatalf("closed %v ok=%v", closed, ok)
	}
	if len(f.calls) != 1 || f.calls[0] != "uci -q show firewall" {
		t.Fatalf("firewall must only be read: %v", f.calls)
	}
	if _, ok := WANPortsOpen(context.Background(), &fakeRun{fail: map[string]bool{"uci": true}}, []int{1}); ok {
		t.Fatal("read failure must be reported")
	}
}

func TestCompileEnvCollectsOnlyWhatIsNeeded(t *testing.T) {
	// No listeners: no ubus call, no firewall read.
	f := &fakeRun{out: map[string]string{"core": "Mihomo Meta v1.19.2 linux"}}
	md := compiler.Mode{Kind: compiler.ModeV4}
	md.Intent.Doc = map[string]any{"inbound": map[string]any{"enabled": true, "listeners": []any{}}}
	env, err := CompileEnv(context.Background(), f, md, "core", true, nil)
	// core -v, then (v1.5.0 PR A) the three read-only Smart UCI gets for a non-Smart core
	if err != nil || env.Core != "v1.19.2" || !env.CoreChecked || len(f.calls) != 4 || env.CoreSmart != "no" {
		t.Fatalf("env %+v err %v calls %v", env, err, f.calls)
	}
	md.Intent.Doc["inbound"] = map[string]any{"enabled": true, "listeners": []any{
		map[string]any{"id": "l0", "mode": "public", "protocol": "ss2022", "listen": "0.0.0.0", "port": 20009}}}
	var warned []string
	f = &fakeRun{out: map[string]string{"ubus": dumpOK, "uci": fwShow}}
	env, err = CompileEnv(context.Background(), f, md, "core", false, func(s string) { warned = append(warned, s) })
	if err != nil || len(env.RouterAddrs) != 1 || env.CoreChecked || len(warned) != 1 || !strings.Contains(warned[0], "20009") {
		t.Fatalf("env %+v err %v warned %v", env, err, warned)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "uci") && c != "uci -q show firewall" && !strings.HasPrefix(c, "uci -q get openclash.config.") {
			t.Fatalf("non read-only uci call %q", c)
		}
	}
	if _, err := CompileEnv(context.Background(), &fakeRun{fail: map[string]bool{"ubus": true}}, md, "core", false, nil); err == nil {
		t.Fatal("listeners without router addresses must fail closed")
	}
}

// v1.5.0 PR A Tier 0: an unreadable version + a trojan listener runs exactly
// one in-memory -t listener probe; a readable version runs none.
type tier0Probe struct {
	cfgs []string
	code int
}

type batchProbe struct {
	cfgs         []string
	reject, skip bool
}

func (p *batchProbe) Test(_ context.Context, raw []byte) (int, bool) {
	p.cfgs = append(p.cfgs, string(raw))
	if p.skip {
		return -1, false
	}
	if p.reject && strings.Contains(string(raw), "xhttp") {
		return 1, true
	}
	return 0, true
}
func TestBatchOutboundChecks(t *testing.T) {
	fs := []string{"anytls", "ca_sha256", "mlkem", "xhttp"}
	p := &batchProbe{}
	caps := probeOutbounds(context.Background(), p, fs)
	if len(p.cfgs) != 1 || strings.Count(p.cfgs[0], "proxies:\n") != 1 || strings.Count(p.cfgs[0], "MATCH,DIRECT") != 1 {
		t.Fatal("invalid batch")
	}
	for _, f := range fs {
		entry := strings.Replace(strings.TrimPrefix(outboundProbeCfgs[f], "proxies:\n"), "name: p,", "name: p_"+f+",", 1)
		if !caps[f] || !strings.Contains(p.cfgs[0], entry) {
			t.Fatal("missing probe", f)
		}
	}
	p = &batchProbe{reject: true}
	caps = probeOutbounds(context.Background(), p, fs)
	if len(p.cfgs) != 5 || caps["xhttp"] || !caps["anytls"] || !caps["ca_sha256"] || !caps["mlkem"] {
		t.Fatal("incorrect fallback")
	}
	p = &batchProbe{skip: true}
	if probeOutbounds(context.Background(), p, fs) != nil || len(p.cfgs) != 1 {
		t.Fatal("retried after a skipped probe")
	}
}

func TestFeatureProbeLowMemory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix file permissions")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "core")
	write := func(data string) {
		if err := os.WriteFile(bin, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("first")
	fake := &tier0Probe{}
	free := true
	p := featureProbe{bin: bin, dir: dir, test: fake, memory: func() bool { return free }}
	check := func(cfg string, want bool) {
		t.Helper()
		code, ran := p.Test(context.Background(), []byte(cfg))
		if (code == 0 && ran) != want {
			t.Fatalf("probe %q returned %d, %v", cfg, code, ran)
		}
	}
	check("outbound", true)
	free = false
	check("outbound", true)
	check("different", false)
	write("second")
	check("outbound", false)
	if len(fake.cfgs) != 1 {
		t.Fatal("low memory started a core")
	}
	free = true
	fake.code = 1
	check("outbound", false)
	free = false
	check("outbound", false)
	free, p.readOnly, fake.code = true, true, 0
	check("outbound", true)
	free = false
	check("outbound", false)
}

func (p *tier0Probe) Test(_ context.Context, cfg []byte) (int, bool) {
	p.cfgs = append(p.cfgs, string(cfg))
	return p.code, true
}

func TestCompileEnvTier0Probe(t *testing.T) {
	md := compiler.Mode{Kind: compiler.ModeV4}
	md.Intent.Doc = map[string]any{"inbound": map[string]any{"enabled": true, "listeners": []any{
		map[string]any{"id": "t1", "mode": "local", "protocol": "trojan", "listen": "127.0.0.1", "port": 24462}}}}
	f := &fakeRun{out: map[string]string{"core": "Mihomo Meta alpha-smart-gdaf3ad0 linux arm64", "ubus": dumpOK}}
	p := &tier0Probe{code: 0}
	env, err := CompileEnvProbe(context.Background(), f, p, md, "core", true, nil)
	if err != nil || env.Core != "" || !env.InCaps["trojan"] || len(p.cfgs) != 1 || !strings.Contains(p.cfgs[0], "type: trojan") {
		t.Fatalf("env %+v err %v probes %q", env, err, p.cfgs)
	}
	p = &tier0Probe{code: 1}
	env, _ = CompileEnvProbe(context.Background(), f, p, md, "core", true, nil)
	if v, ok := env.InCaps["trojan"]; !ok || v {
		t.Fatalf("failed probe must record unsupported: %+v", env.InCaps)
	}
	f = &fakeRun{out: map[string]string{"core": "Mihomo Meta v1.19.34 linux arm64", "ubus": dumpOK}}
	p = &tier0Probe{}
	env, _ = CompileEnvProbe(context.Background(), f, p, md, "core", true, nil)
	if len(p.cfgs) != 0 || env.InCaps != nil {
		t.Fatalf("readable version must not probe: %q %+v", p.cfgs, env.InCaps)
	}
	env, _ = CompileEnvProbe(context.Background(), &fakeRun{out: map[string]string{"core": "Mihomo Meta alpha-x", "ubus": dumpOK}}, nil, md, "core", true, nil)
	if env.InCaps != nil {
		t.Fatalf("no prober (low memory): no caps, %+v", env.InCaps)
	}
}

// v2.2.0: an unreadable version probes each self node feature above the
// base core once (anytls here); a readable version probes nothing.
func TestCompileEnvOutboundProbe(t *testing.T) {
	md := compiler.Mode{Kind: compiler.ModeV4}
	st := vault.New()
	if err := st.Put("n1", vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"protocol": "anytls", "server": "198.51.100.7", "port": "443", "password": "p"}}, "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	md.Vault = st
	md.Intent.Doc = map[string]any{"self_nodes": []any{map[string]any{"id": "n1", "node_ref": "n1"}}}
	f := &fakeRun{out: map[string]string{"core": "Mihomo Meta alpha-smart-gdaf3ad0 linux arm64"}}
	p := &tier0Probe{code: 0}
	env, err := CompileEnvProbe(context.Background(), f, p, md, "core", true, nil)
	if err != nil || !env.OutCaps["anytls"] || len(p.cfgs) != 1 || !strings.Contains(p.cfgs[0], "type: anytls") || !strings.Contains(p.cfgs[0], "MATCH,DIRECT") {
		t.Fatalf("env %+v err %v probes %q", env, err, p.cfgs)
	}
	p = &tier0Probe{code: 1}
	env, _ = CompileEnvProbe(context.Background(), f, p, md, "core", true, nil)
	if v, ok := env.OutCaps["anytls"]; !ok || v {
		t.Fatalf("failed probe must record unsupported: %+v", env.OutCaps)
	}
	f = &fakeRun{out: map[string]string{"core": "Mihomo Meta v1.19.34 linux arm64"}}
	p = &tier0Probe{}
	env, _ = CompileEnvProbe(context.Background(), f, p, md, "core", true, nil)
	if len(p.cfgs) != 0 || env.OutCaps != nil {
		t.Fatalf("readable version must not probe: %q %+v", p.cfgs, env.OutCaps)
	}
}
