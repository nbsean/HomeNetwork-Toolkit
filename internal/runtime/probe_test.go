package runtime

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type call struct {
	name  string
	args  []string
	stdin string
}

// fakeRunner is the platform.Runner test stub: a handler per base command.
type fakeRunner struct {
	calls []call
	h     map[string]func(args []string, stdin string) (string, int)
}

func (f *fakeRunner) Run(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, int, error) {
	f.calls = append(f.calls, call{name, append([]string(nil), args...), string(stdin)})
	base := filepath.Base(name)
	if h, ok := f.h[base]; ok {
		out, code := h(args, string(stdin))
		return []byte(out), nil, code, nil
	}
	return nil, nil, 127, nil
}

type logSink struct{ lines []string }

func (l *logSink) log(s string)  { l.lines = append(l.lines, "[homenet] "+s) }
func (l *logSink) warn(s string) { l.lines = append(l.lines, "[homenet][WARN] "+s) }
func (l *logSink) has(s string) bool {
	for _, x := range l.lines {
		if x == s {
			return true
		}
	}
	return false
}

const probeSecret = "Zq9-canary-secret-77x"

type probeFixture struct {
	env  ProbeEnv
	run  *fakeRunner
	sink *logSink
	oc   string
}

func newProbeFixture(t *testing.T, cfgYAML string) *probeFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("posix exec bits and paths")
	}
	oc := t.TempDir()
	os.MkdirAll(filepath.Join(oc, "config"), 0o755)
	os.WriteFile(filepath.Join(oc, "config", "a.yaml"), []byte(cfgYAML), 0o600)
	curl := filepath.Join(t.TempDir(), "curl")
	os.WriteFile(curl, []byte("#!/bin/sh\nexit 1\n"), 0o755)
	fr := &fakeRunner{h: map[string]func([]string, string) (string, int){}}
	sink := &logSink{}
	env := ProbeEnv{
		Locate:       LocateEnv{OpenClashDir: oc, RuntimeActiveCfg: "config/a.yaml"},
		Run:          fr,
		ProbeURL:     "https://www.gstatic.com/generate_204",
		ProbeCurlBin: curl,
		Attempts:     1,
		Log:          sink.log,
		Warn:         sink.warn,
		Sleep:        func(int) {},
		Look: func(n string) string {
			if n == "nslookup" {
				return "/bin/nslookup"
			}
			return ""
		},
	}
	fr.h["nslookup"] = func([]string, string) (string, int) { return "ok", 0 }
	// mock pid is non-numeric, so bash (and Go) fall through to pgrep.
	fr.h["pgrep"] = func([]string, string) (string, int) { return "1 clash_meta\n", 0 }
	fr.h["curl"] = healthyCurl
	return &probeFixture{env, fr, sink, oc}
}

const loopbackCfg = "external-controller: 127.0.0.1:9090\nmixed-port: 7890\nsecret: " + probeSecret + "\n" +
	"proxies:\n  - name: \"US-Self-Direct-LAX\"\n  - name: \"US-Self-Relay-LAX\"\n    dialer-proxy: x\n"

func lastURL(args []string) string { return args[len(args)-1] }

func healthyCurl(args []string, stdin string) (string, int) {
	u := lastURL(args)
	switch {
	case strings.HasSuffix(u, "/version"):
		return "{}\n200", 0
	case strings.HasPrefix(u, "https://"):
		return "\n204", 0
	case strings.HasSuffix(u, "/providers/proxies"):
		return `{"providers":{"sub_a":{"proxies":[1,2]}}}` + "\n200", 0
	case strings.Contains(u, "/healthcheck") || strings.Contains(u, "/delay"):
		return `{"delay":42}` + "\n200", 0
	}
	return "\n000", 0
}

func TestProbeOnceHappyPathAndCredentialsOnStdin(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	id, ok := f.env.ProbeOnce(context.Background(), "")
	if !ok || id.PID != "mock" {
		t.Fatalf("probe failed: %v\n%s", id, strings.Join(f.sink.lines, "\n"))
	}
	for _, want := range []string{
		"[homenet] PASS controller", "[homenet] PASS mixed-port/egress", "[homenet] PASS DNS",
		"[homenet] PASS subscription-providers (providers=1, total=2)",
		"[homenet] PASS direct (US-Self-Direct-LAX)", "[homenet] PASS relay (US-Self-Relay-LAX)",
	} {
		if !f.sink.has(want) {
			t.Errorf("missing line %q in\n%s", want, strings.Join(f.sink.lines, "\n"))
		}
	}
	sawHeader := false
	for _, c := range f.run.calls {
		if strings.Contains(strings.Join(c.args, " "), probeSecret) {
			t.Fatalf("secret leaked into argv: %v", c.args)
		}
		if strings.Contains(c.stdin, "Authorization: Bearer "+probeSecret) {
			sawHeader = true
		}
	}
	if !sawHeader {
		t.Fatal("bearer header must be passed via stdin (--header @-)")
	}
	for _, l := range f.sink.lines {
		if strings.Contains(l, probeSecret) {
			t.Fatalf("secret leaked into log: %q", l)
		}
	}
}

func TestProbeProxyAuthViaCurlConfigStdin(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg+"authentication:\n  - \"user:"+probeSecret+"\"\n")
	if _, ok := f.env.ProbeOnce(context.Background(), ""); !ok {
		t.Fatalf("probe failed:\n%s", strings.Join(f.sink.lines, "\n"))
	}
	found := false
	for _, c := range f.run.calls {
		if strings.Contains(strings.Join(c.args, " "), probeSecret) {
			t.Fatalf("proxy credential leaked into argv: %v", c.args)
		}
		if c.stdin == `proxy-user = "user:`+probeSecret+`"`+"\n" {
			found = strings.Contains(strings.Join(c.args, " "), "-K -")
		}
	}
	if !found {
		t.Fatal("proxy-user must be passed via -K - stdin")
	}
}

func TestProbeNodeDelayRetries(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	delayCalls := 0
	f.run.h["curl"] = func(args []string, stdin string) (string, int) {
		u := lastURL(args)
		if strings.Contains(u, "/healthcheck") {
			return "nf\n404", 0
		}
		if strings.Contains(u, "/delay") {
			delayCalls++
			return `{"delay":0}` + "\n200", 0
		}
		return healthyCurl(args, stdin)
	}
	f.env.NodeRetries = "3"
	if _, ok := f.env.ProbeOnce(context.Background(), ""); ok {
		t.Fatal("delay 0 must fail")
	}
	if delayCalls != 6 {
		t.Fatalf("NODE_PROBE_RETRIES=3 x 2 roles => 6 delay calls, got %d", delayCalls)
	}
	if !f.sink.has("[homenet][WARN] FAIL relay (US-Self-Relay-LAX): HTTP=200 delay_valid=0") {
		t.Fatalf("missing relay FAIL line:\n%s", strings.Join(f.sink.lines, "\n"))
	}
	if nodeRetries("abc") != 1 || nodeRetries("0") != 1 || nodeRetries("") != 2 {
		t.Fatal("nodeRetries guard")
	}
}

func TestProbeCurlMissingNotRun(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	f.env.ProbeCurlBin = filepath.Join(t.TempDir(), "absent")
	if _, ok := f.env.ProbeOnce(context.Background(), ""); ok {
		t.Fatal("must fail")
	}
	for _, s := range []string{"controller", "mixed-port/egress", "direct", "relay"} {
		if !f.sink.has("[homenet][WARN] NOT_RUN " + s + ": curl missing") {
			t.Errorf("missing NOT_RUN %s", s)
		}
	}
}

func TestProbeControllerDownNotRun(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	f.run.h["curl"] = func(args []string, stdin string) (string, int) {
		if strings.HasSuffix(lastURL(args), "/version") {
			return "", 7
		}
		return healthyCurl(args, stdin)
	}
	if _, ok := f.env.ProbeOnce(context.Background(), ""); ok {
		t.Fatal("must fail")
	}
	for _, s := range []string{"FAIL controller: HTTP=000", "NOT_RUN airport-providers: controller unavailable", "NOT_RUN relay: controller unavailable"} {
		if !f.sink.has("[homenet][WARN] " + s) {
			t.Errorf("missing %q", s)
		}
	}
}

func TestProbeServiceMissingFails(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	delete(f.run.h, "pgrep")
	if _, ok := f.env.ProbeOnce(context.Background(), ""); ok {
		t.Fatal("must fail")
	}
	if !f.sink.has("[homenet][WARN] FAIL service: 未检测到运行中的 clash_meta/mihomo 进程") {
		t.Fatalf("got %v", f.sink.lines)
	}
}

func TestProbeConnectivityAttempts(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	f.env.Attempts = 3
	f.env.ProbeCurlBin = "/nonexistent"
	if _, ok := f.env.ProbeConnectivity(context.Background(), ""); ok {
		t.Fatal("must fail")
	}
	if !f.sink.has("[homenet] [probe 3/3] 执行真实数据面双路探活...") {
		t.Fatal("attempt banner")
	}
}

// --- DNS (design decision: IP literal / busybox nslookup / fail-closed) ---

func dnsRun(t *testing.T, f *probeFixture, url string) {
	t.Helper()
	f.env.ProbeURL = url
	r := &probeRun{p: f.env, ctx: context.Background(), allOK: true}
	r.dns()
}

func TestDNSIPLiteralPassesWithoutLookup(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	for _, u := range []string{"http://203.0.113.9/generate_204", "http://[2001:db8::1]:80/x"} {
		f.run.calls = nil
		dnsRun(t, f, u)
		if len(f.run.calls) != 0 {
			t.Fatalf("%s: nslookup must not run for literals", u)
		}
	}
	if !f.sink.has("[homenet] PASS DNS") {
		t.Fatal("literal must PASS DNS")
	}
}

func TestDNSNslookupStubZeroAndNonZero(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	dnsRun(t, f, "https://www.gstatic.com/generate_204")
	if !f.sink.has("[homenet] PASS DNS") || len(f.run.calls) != 1 || f.run.calls[0].args[0] != "www.gstatic.com" {
		t.Fatalf("rc 0 must PASS: %v %v", f.sink.lines, f.run.calls)
	}
	f.run.h["nslookup"] = func([]string, string) (string, int) { return "", 1 }
	dnsRun(t, f, "https://www.gstatic.com/generate_204")
	if !f.sink.has("[homenet][WARN] FAIL DNS: 无法解析 www.gstatic.com") {
		t.Fatalf("rc 1 must FAIL: %v", f.sink.lines)
	}
}

func TestDNSNslookupMissingFailsClosed(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	f.env.Look = func(string) string { return "" }
	dnsRun(t, f, "https://example.com/x")
	if !f.sink.has("[homenet][WARN] FAIL DNS: 无法解析 example.com") || len(f.run.calls) != 0 {
		t.Fatalf("missing nslookup must fail closed: %v", f.sink.lines)
	}
}

func TestDNSIllegalHostRejectedWithoutExec(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	for _, u := range []string{"http://-oops.example/x", "http://a%20b/x", "http://ex;ample/x"} {
		f.run.calls = nil
		dnsRun(t, f, u)
		if len(f.run.calls) != 0 {
			t.Fatalf("%s: nslookup executed for illegal host", u)
		}
	}
	if f.sink.has("[homenet] PASS DNS") {
		t.Fatal("illegal host must never PASS")
	}
	if validLookupHost("-x") || validLookupHost("") || !validLookupHost("www.gstatic.com") {
		t.Fatal("validLookupHost")
	}
}

func TestProbeFailedHandshake(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	for _, rc := range []int{35, 60, 28, 6, 7} {
		f.run.h["curl"] = func([]string, string) (string, int) { return "body-private\n000", rc }
		r := probeRun{ctx: context.Background(), p: f.env, curl: "curl", allOK: true}
		r.egress()
		if r.allOK || !f.sink.has("[homenet][WARN] FAIL mixed-port/egress: HTTP=000 stage="+ServiceError(rc)) || strings.Contains(strings.Join(f.sink.lines, " "), "body-private") {
			t.Fatal("transport failure lost or exposed")
		}
	}
}
