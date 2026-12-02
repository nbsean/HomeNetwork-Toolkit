//go:build linux

package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// PR-ENV-CHECK unit tests (synthetic data only, no device): -v parsing,
// probe mapping, low-memory skip, streaming scan, firewall detection, the
// frozen code table, the A5(e) mismatch check and the cache shapes.

type fakeProbe struct {
	code  map[int]int
	fail  map[int]bool
	calls []string
}

func (f *fakeProbe) Test(_ context.Context, cfg []byte) (int, bool) {
	f.calls = append(f.calls, string(cfg))
	i := len(f.calls) - 1
	if f.fail[i] {
		return -1, false
	}
	return f.code[i], true
}

// envBox is a synthetic host under a temp root: PATH holds only the listed
// tool names (sh stubs; `uci` prints the box UCI values).
type envBox struct {
	root, bin string
	e         platform.CLIEnv
	run       *fakeRun
}

func newEnvBox(t *testing.T, tools ...string) *envBox {
	t.Helper()
	root := t.TempDir()
	b := &envBox{root: root, bin: filepath.Join(root, "bin"), run: &fakeRun{out: map[string]string{}, code: map[string]int{}, fail: map[string]bool{}}}
	os.MkdirAll(b.bin, 0o700)
	for _, n := range tools {
		b.tool(n, "exit 0\n")
	}
	t.Setenv("PATH", b.bin)
	oc := filepath.Join(root, "oc")
	os.MkdirAll(filepath.Join(oc, "core"), 0o700)
	core := filepath.Join(oc, "core", "clash_meta")
	b.e = platform.CLIEnv{EnvCheckCache: filepath.Join(root, "run", "homenet", "envcheck.json"), CoreBin: core, OpenClashDir: oc,
		OpenClashInit: filepath.Join(root, "etc", "init.d", "openclash"), BackupDir: filepath.Join(root, "bk"), RuntimeProcRoot: filepath.Join(root, "proc")}
	t.Setenv("HOMENET_PROC_MEMINFO", filepath.Join(root, "meminfo"))
	t.Setenv("HOMENET_ETC", filepath.Join(root, "etc", "homenet"))
	os.MkdirAll(filepath.Join(root, "tmp"), 0o700)
	os.MkdirAll(filepath.Join(root, "overlay"), 0o700)
	b.mem(100000)
	return b
}

func (b *envBox) tool(name, body string) {
	os.WriteFile(filepath.Join(b.bin, name), []byte("#!/bin/sh\n"+body), 0o755)
}

func (b *envBox) put(rel, body string, mode os.FileMode) {
	p := filepath.Join(b.root, rel)
	os.MkdirAll(filepath.Dir(p), 0o700)
	os.WriteFile(p, []byte(body), mode)
}

func (b *envBox) uci(kv string) {
	os.WriteFile(filepath.Join(b.root, "uci.txt"), []byte(kv), 0o600)
	b.tool("uci", "while IFS= read -r l; do printf '%s\n' \"$l\"; done < "+filepath.Join(b.root, "uci.txt")+"\n")
}

func (b *envBox) mem(kib int) {
	os.WriteFile(filepath.Join(b.root, "meminfo"), []byte("MemTotal: 250000 kB\nMemFree: 1000 kB\nMemAvailable: "+strconv.Itoa(kib)+" kB\n"), 0o600)
}

func (b *envBox) core(v string) {
	os.WriteFile(b.e.CoreBin, []byte("#!/bin/sh\n"), 0o755)
	b.run.out[b.e.CoreBin] = v
}

// healthy installs everything a clean OpenWrt fw4 host has.
func (b *envBox) healthy() {
	b.put("etc/init.d/openclash", "#!/bin/sh\n", 0o755)
	b.put("etc/config/openclash", "config openclash 'config'\n", 0o600)
	b.put("etc/ssl/certs/ca-certificates.crt", "x", 0o600)
	os.MkdirAll(filepath.Join(b.root, "sys", "module", "nft_tproxy"), 0o700)
	for _, p := range []string{"dnsmasq-full", "ip-full", "kmod-tun", "unzip", "jsonfilter", "ruby", "ruby-yaml"} {
		b.put("usr/lib/opkg/info/"+p+".control", "Package: "+p+"\nVersion: 1\n", 0o600)
	}
	b.put("usr/lib/opkg/info/luci-app-openclash.control", "Package: luci-app-openclash\nVersion: 0.48.002-1\n", 0o600)
	b.core("Mihomo Meta v1.19.34 linux arm64 with go1.24.4\n")
}

var allTools = []string{"uci", "curl", "bash", "ubus", "ip", "nslookup", "netstat", "fw4"}

// envView is the decoded status line of one run.
type envView struct {
	State, Source, Firewall string
	ProbeState              string `json:"probe_state"`
	Checks                  []struct{ Code, Level string }
	Counts                  struct{ Fatal, Warn, Info int }
	Caps                    map[string]string `json:"capabilities"`
	Core                    struct {
		Version *string
		Flavor  string
	}
	Mem *int64 `json:"mem_available_kib"`
}

func (b *envBox) check(t *testing.T, probe CoreProbe, prev []string) (envView, []string) {
	t.Helper()
	var a []string
	if probe == nil {
		a = EnvCheck(context.Background(), b.run, nil, &b.e, b.root, prev, time.Now())
	} else {
		a = EnvCheck(context.Background(), b.run, probe, &b.e, b.root, prev, time.Now())
	}
	line, ok := envRender(envRecordOf(a), time.Time{})
	if !ok || len(a) != rN {
		t.Fatalf("record off-schema: %q", a)
	}
	var v envView
	if err := json.Unmarshal([]byte(line), &v); err != nil {
		t.Fatalf("not JSON (%v): %s", err, line)
	}
	assertEnvSchema(t, line)
	return v, a
}

func scanOf(a []string) string { return a[rScan] }
func codes(d envView) string {
	var s []string
	for _, c := range d.Checks {
		s = append(s, c.Code)
	}
	return strings.Join(s, ",")
}

func capsOf(v envView) string {
	var s []string
	for _, n := range []string{"smart", "anytls_out", "anytls_in", "trojan_in", "hysteria2", "direct_nameserver"} {
		s = append(s, v.Caps[n])
	}
	return strings.Join(s, " ")
}

func TestEnvParseCoreVersion(t *testing.T) {
	for _, c := range []struct{ out, ver, flavor string }{
		{"Mihomo Meta v1.19.34 linux arm64 with go1.24.4 Mon Oct  6 2025\nUse tags: with_gvisor", "v1.19.34", "meta"},
		{"Mihomo Meta alpha-abc123 linux amd64 with go1.24.4", "", "alpha"},
		{"Mihomo Meta alpha-smart-2c8c9e1 linux arm64 with go1.24.4", "", "alpha_smart"},
		{"Mihomo Meta v1.19.10-alpha-smart-1a2b linux arm64", "v1.19.10", "alpha_smart"},
		{"", "", "unknown"},
		{"garbage", "", "unknown"},
	} {
		v, f := ParseCoreVersion([]byte(c.out))
		if v != c.ver || f != c.flavor {
			t.Errorf("%q -> %q %q, want %q %q", c.out, v, f, c.ver, c.flavor)
		}
	}
}

// -v -> core/flavor/checks for release, alpha, alpha_smart, empty, failure.
func TestEnvCoreVersionCases(t *testing.T) {
	for _, c := range []struct {
		out, flavor, want, ver string
		fail                   bool
	}{
		{"Mihomo Meta v1.19.34 linux", "meta", "", "v1.19.34", false},
		{"Mihomo Meta v1.19.1 linux", "meta", "core_version_old", "v1.19.1", false},
		{"Mihomo Meta alpha-abc123 linux", "alpha", "core_version_alpha", "", false},
		{"Mihomo Meta alpha-smart-abc linux", "alpha_smart", "core_version_alpha", "", false},
		// alpha fixture samples: commit hash only -> null (schema: null|vX.Y.Z);
		// an embedded release is kept and the alpha code is not raised
		{"Mihomo Meta alpha-smart-2c8c9e1 linux arm64 with go1.24.4", "alpha_smart", "core_version_alpha", "", false},
		{"Mihomo Meta alpha-abc123 linux amd64 with go1.24.4", "alpha", "core_version_alpha", "", false},
		{"Mihomo Meta v1.19.10-alpha-smart-1a2b linux arm64", "alpha_smart", "", "v1.19.10", false},
		{"", "unknown", "core_version_unreadable", "", false},
		{"", "unknown", "core_exec_failed", "", true},
	} {
		b := newEnvBox(t, allTools...)
		b.healthy()
		b.core(c.out)
		b.run.fail[b.e.CoreBin] = c.fail
		v, _ := b.check(t, nil, nil)
		ver := ""
		if v.Core.Version != nil {
			ver = *v.Core.Version
		}
		if codes(v) != c.want || v.Core.Flavor != c.flavor || ver != c.ver {
			t.Errorf("%q: checks %q flavor %q version %q", c.out, codes(v), v.Core.Flavor, ver)
		}
		if v.ProbeState != "not_run" || v.Source != "sync" {
			t.Errorf("sync refresh: probe_state %q source %q", v.ProbeState, v.Source)
		}
	}
}

func TestEnvHealthyIsOKAndVersionTable(t *testing.T) {
	b := newEnvBox(t, allTools...)
	b.healthy()
	v, _ := b.check(t, nil, nil)
	if v.State != "ok" || len(v.Checks) != 0 || v.Firewall != "fw4" || v.Mem == nil || *v.Mem != 100000 {
		t.Fatalf("healthy: %+v", v)
	}
	if capsOf(v) != "unsupported supported supported supported supported supported" {
		t.Fatalf("caps %s", capsOf(v))
	}
	b.core("Mihomo Meta v1.19.2 linux")
	if v, _ = b.check(t, nil, nil); capsOf(v) != "unsupported unsupported unsupported unsupported supported supported" {
		t.Fatalf("v1.19.2 caps %s", capsOf(v))
	}
}

// doctor --env: probe rc -> capabilities, serial, in-memory configs only.
func TestEnvProbesMapExitCodes(t *testing.T) {
	b := newEnvBox(t, allTools...)
	b.healthy()
	pr := &fakeProbe{code: map[int]int{0: 1, 2: 0, 3: 1}, fail: map[int]bool{4: true}}
	v, _ := b.check(t, pr, nil)
	if v.ProbeState != "done" || capsOf(v) != "unsupported supported supported unsupported unknown supported" || len(pr.calls) != 5 || v.Source != "doctor_env" {
		t.Fatalf("probe_state %q caps %s calls %d", v.ProbeState, capsOf(v), len(pr.calls))
	}
	golden, err := os.ReadFile(filepath.Join("testdata", "envcheck_probes.golden"))
	if err != nil || string(golden) != strings.Join(pr.calls, "---\n") {
		t.Fatalf("probe configs differ from golden (%v):\n%s", err, strings.Join(pr.calls, "---\n"))
	}
	if _, err := os.Stat(b.e.EnvCheckCache); !os.IsNotExist(err) {
		t.Fatal("EnvCheck itself must not write")
	}
}

func TestEnvLowMemorySkipsProbesNeutrally(t *testing.T) {
	b := newEnvBox(t, allTools...)
	b.healthy()
	b.mem(49151)
	pr := &fakeProbe{}
	if v, _ := b.check(t, pr, nil); v.ProbeState != "skipped_low_mem" || len(pr.calls) != 0 || v.State != "ok" || len(v.Checks) != 0 {
		t.Fatalf("low mem: %q calls %d state %q checks %q", v.ProbeState, len(pr.calls), v.State, codes(v))
	}
	b.mem(24575) // mem_low boundary (== MEM_WARN_MB 24)
	if v, _ := b.check(t, pr, nil); codes(v) != "mem_low" || v.State != "warn" || v.Counts.Warn != 1 {
		t.Fatalf("24575 KiB: %q %q", codes(v), v.State)
	}
	b.mem(24576)
	if v, _ := b.check(t, pr, nil); codes(v) != "" {
		t.Fatalf("24576 KiB: %q", codes(v))
	}
	b.mem(49152)
	if v, _ := b.check(t, pr, nil); v.ProbeState != "done" {
		t.Fatalf("49152 KiB: %q", v.ProbeState)
	}
	b.put("bk/pending", "", 0o600)
	if v, _ := b.check(t, pr, nil); v.ProbeState != "skipped_busy" || v.State != "ok" {
		t.Fatalf("busy: %q %q", v.ProbeState, v.State)
	}
}

// The core -v child is skipped like the -t probes below 48 MiB
// (envProbeMinKiB) of a known MemAvailable: no fork at all, version null,
// flavor/capabilities unknown, no core code, probe_state from the existing
// closed set (skipped_busy before skipped_low_mem; not_run for sync).
func TestEnvLowMemorySkipsCoreVersionChild(t *testing.T) {
	coreCalls := func(b *envBox) (n int) {
		for _, c := range b.run.calls {
			if strings.HasPrefix(c, b.e.CoreBin+" ") {
				n++
			}
		}
		return
	}
	for _, c := range []struct {
		name         string
		kib          int // 0: meminfo unreadable
		probe, busy  bool
		runs         bool
		state, flav  string
		checks, caps string
	}{
		{"doctor 49151", 49151, true, false, false, "skipped_low_mem", "unknown", "", "unknown unknown unknown unknown unknown unknown"},
		{"doctor 24575", 24575, true, false, false, "skipped_low_mem", "unknown", "mem_low", "unknown unknown unknown unknown unknown unknown"},
		{"doctor busy 30000", 30000, true, true, false, "skipped_busy", "unknown", "", "unknown unknown unknown unknown unknown unknown"},
		{"sync 49151", 49151, false, false, false, "not_run", "unknown", "", "unknown unknown unknown unknown unknown unknown"},
		{"doctor 49152", 49152, true, false, true, "done", "meta", "", "unknown unknown unknown unknown unknown supported"},
		{"sync 49152", 49152, false, false, true, "not_run", "meta", "", "unsupported supported supported supported supported supported"},
		{"doctor meminfo unreadable", 0, true, false, true, "skipped_low_mem", "meta", "", "unsupported supported supported supported supported supported"},
	} {
		b := newEnvBox(t, allTools...)
		b.healthy()
		if c.kib > 0 {
			b.mem(c.kib)
		} else {
			os.Remove(filepath.Join(b.root, "meminfo"))
		}
		if c.busy {
			b.put("bk/pending", "", 0o600)
		}
		var pr *fakeProbe
		var v envView
		if c.probe {
			pr = &fakeProbe{fail: map[int]bool{0: true, 1: true, 2: true, 3: true, 4: true}}
			v, _ = b.check(t, pr, nil)
		} else {
			v, _ = b.check(t, nil, nil)
		}
		n := coreCalls(b)
		if (n == 1) != c.runs || n > 1 || v.ProbeState != c.state || v.Core.Flavor != c.flav || codes(v) != c.checks || capsOf(v) != c.caps {
			t.Errorf("%s: core calls %d probe_state %q flavor %q checks %q caps %s", c.name, n, v.ProbeState, v.Core.Flavor, codes(v), capsOf(v))
		}
		if !c.runs && (v.Core.Version != nil || (pr != nil && len(pr.calls) != 0)) {
			t.Errorf("%s: skipped -v must leave version null and run no -t probe", c.name)
		}
	}
}

func TestEnvScanAcrossBufferBoundary(t *testing.T) {
	needle := []byte("direct-nameserver")
	p := filepath.Join(t.TempDir(), "bin")
	for _, size := range []int{32, 64, envScanBuf} {
		for off := size - len(needle) - 2; off <= size+2; off++ {
			for _, pos := range []int{off, off + size - len(needle) + 1} {
				data := bytes.Repeat([]byte{'x'}, 3*size)
				copy(data[pos:], needle)
				os.WriteFile(p, data, 0o600)
				if ok, err := scanFile(p, needle, size); !ok || err != nil {
					t.Fatalf("buf %d: needle at %d missed (%v)", size, pos, err)
				}
				data[pos+len(needle)-1] = 'y'
				os.WriteFile(p, data, 0o600)
				if ok, _ := scanFile(p, needle, size); ok {
					t.Fatalf("buf %d: false hit at %d", size, pos)
				}
			}
		}
	}
	if envScanBuf < 32<<10 || envScanBuf > 64<<10 {
		t.Fatalf("scan buffer %d outside 32-64 KiB", envScanBuf)
	}
	src, _ := os.ReadFile("envcheck.go")
	for _, bad := range []string{"os.ReadFile(", "io.ReadAll("} {
		if bytes.Contains(src, []byte(bad)) {
			t.Fatalf("envcheck.go must not use %s", bad)
		}
	}
}

// The scan runs only when the version is unreadable; an unchanged binary
// (size+mtime) reuses the cached result.
func TestEnvScanOnlyWithoutVersion(t *testing.T) {
	b := newEnvBox(t, allTools...)
	b.healthy()
	big := bytes.Repeat([]byte{0}, 3*envScanBuf)
	copy(big[envScanBuf-5:], "direct-nameserver")
	os.WriteFile(b.e.CoreBin, big, 0o755)
	b.run.out[b.e.CoreBin] = "Mihomo Meta alpha-smart-abc linux"
	v, fp := b.check(t, nil, nil)
	if v.Caps["direct_nameserver"] != "supported" || scanOf(fp) != "supported" || v.Caps["smart"] != "supported" {
		t.Fatalf("alpha scan: caps %s fp %+v", capsOf(v), fp)
	}
	// The cached result wins while size+mtime (and the path) match.
	prev := append([]string(nil), fp...)
	prev[rScan] = "unsupported"
	if v, _ = b.check(t, nil, prev); v.Caps["direct_nameserver"] != "unsupported" {
		t.Fatal("cached scan result not reused")
	}
	b.run.out[b.e.CoreBin] = "Mihomo Meta v1.19.1 linux"
	if v, fp = b.check(t, nil, nil); scanOf(fp) != "-" || v.Caps["direct_nameserver"] != "unsupported" {
		t.Fatalf("versioned core must not be scanned: %+v", fp)
	}
}

func TestEnvFirewallFw4FirstThenFw3(t *testing.T) {
	for _, c := range []struct {
		tools      []string
		fw, checks string
	}{
		{[]string{"fw4", "iptables", "nft"}, "fw4", ""},
		{[]string{"iptables", "nft"}, "fw3", "tproxy_module_missing"},
		{[]string{"nft"}, "none", "firewall_none"},
	} {
		b := newEnvBox(t, append([]string{"uci", "curl", "bash", "ubus", "ip", "nslookup", "ss"}, c.tools...)...)
		b.healthy()
		if v, _ := b.check(t, nil, nil); v.Firewall != c.fw || codes(v) != c.checks {
			t.Errorf("%v: fw %q checks %q", c.tools, v.Firewall, codes(v))
		}
	}
	b := newEnvBox(t, append(allTools, "iptables")...)
	b.healthy()
	os.Remove(filepath.Join(b.bin, "fw4"))
	b.put("lib/modules/6.6.1/xt_TPROXY.ko", "", 0o600)
	if v, _ := b.check(t, nil, nil); v.Firewall != "fw3" || codes(v) != "" {
		t.Fatalf("fw3 with .ko: %q %q", v.Firewall, codes(v))
	}
}

func TestEnvMissingToolsAndInstall(t *testing.T) {
	b := newEnvBox(t, "fw4")
	v, _ := b.check(t, nil, nil)
	want := "bash_missing,ca_bundle_missing,core_missing,curl_missing,ip_missing,netstat_ss_missing,nslookup_missing," +
		"openclash_config_missing,openclash_init_missing,pkg_db_unreadable,tproxy_module_missing,ubus_missing,uci_missing"
	if codes(v) != want || v.State != "bad" || v.Counts.Fatal != 4 || v.Counts.Warn != 5 || v.Counts.Info != 4 {
		t.Fatalf("checks %q state %q counts %+v", codes(v), v.State, v.Counts)
	}
	os.RemoveAll(b.e.OpenClashDir)
	if v, _ = b.check(t, nil, nil); !strings.Contains(codes(v), "openclash_not_installed") ||
		strings.Contains(codes(v), "openclash_init_missing") || strings.Contains(codes(v), "openclash_config_missing") {
		t.Fatalf("not installed: %q", codes(v))
	}
	b = newEnvBox(t, allTools...)
	b.healthy()
	os.RemoveAll(filepath.Join(b.root, "usr/lib/opkg/info"))
	b.put("usr/lib/opkg/info/luci-app-openclash.control", "Package: luci-app-openclash\nVersion: 0.47.9-1\n", 0o600)
	b.put("usr/lib/opkg/info/ruby.control", "Package: ruby\n", 0o600)
	if v, _ = b.check(t, nil, nil); codes(v) != "dep_dnsmasq_full_missing,dep_ip_full_missing,dep_jsonfilter_missing,dep_kmod_tun_missing,dep_unzip_missing,openclash_version_untested,ruby_yaml_missing" {
		t.Fatalf("deps: %q", codes(v))
	}
}

var reEnvCode = regexp.MustCompile(`^[a-z][a-z0-9_]{1,47}$`)

// The closed code set and its levels are pinned by a golden file (frozen
// order of the alignment table).
func TestEnvCodeTableGolden(t *testing.T) {
	got := map[string]string{}
	for i, n := range envNames {
		if !reEnvCode.MatchString(n) || (i > 0 && envNames[i-1] >= n) {
			t.Fatalf("code %q invalid or out of byte order", n)
		}
		got[n] = envLevel(i)
	}
	for i, c := range map[int]string{cCoreExec: "core_exec_failed", cCoreMissing: "core_missing", cCoreAlpha: "core_version_alpha", cCoreOld: "core_version_old",
		cCoreUnreadable: "core_version_unreadable", cDNSIPv6: "dns_ipv6_uci_mismatch", cFirewallNone: "firewall_none", cIntentProto: "intent_protocol_unsupported",
		cMemLow: "mem_low", cOCConfig: "openclash_config_missing", cOCInit: "openclash_init_missing",
		cOCNotInstalled: "openclash_not_installed", cOCVersion: "openclash_version_untested", cOverlayLow: "overlay_space_low",
		cRuby: "ruby_missing", cRubyYAML: "ruby_yaml_missing", cSmart: "smart_enabled_unsupported", cTmpLow: "tmp_space_low", cTproxy: "tproxy_module_missing"} {
		if envNames[i] != c {
			t.Errorf("index %d is %q, want %q", i, envNames[i], c)
		}
	}
	golden, err := os.ReadFile(filepath.Join("testdata", "envcheck_codes.golden"))
	lines := strings.Split(strings.TrimSuffix(string(golden), "\n"), "\n")
	if err != nil || len(lines) != 33 || len(envNames) != 33 {
		t.Fatalf("golden %v, %d lines, %d codes", err, len(lines), len(envNames))
	}
	for _, l := range lines {
		code, lv, _ := strings.Cut(l, " ")
		if got[code] != lv {
			t.Errorf("%s: level %q, golden %q", code, got[code], lv)
		}
	}
}

// A5(e): ipv6_dns vs the running dns.ipv6 only (ipv6_enable never
// compared): consistent, mismatch, tx busy, runtime config unreadable, plus
// dns.ipv6 absent and an unparsable ipv6_dns.
func TestEnvDNSIPv6Mismatch(t *testing.T) {
	for _, c := range []struct {
		name, uci, cfg string
		busy, want     bool
	}{
		{"consistent", "ipv6_dns='1'\nopenclash.config.ipv6_enable='0'\n", "dns:\n  enable: true\n  ipv6: true\n", false, false},
		{"mismatch", "ipv6_dns='0'\nopenclash.config.ipv6_enable='1'\n", "mode: rule\ndns:\n  ipv6: true # x\nipv6: false\n", false, true},
		{"tx busy", "ipv6_dns='0'\n", "dns:\n  ipv6: true\n", true, false},
		{"runtime unreadable", "ipv6_dns='0'\n", "", false, false},
		{"no dns.ipv6", "ipv6_dns='0'\n", "dns:\n  enable: true\nipv6: true\n", false, false},
		{"uci unparsable", "ipv6_dns='yes'\n", "dns:\n  ipv6: true\n", false, false},
	} {
		b := newEnvBox(t, allTools...)
		b.healthy()
		b.uci("openclash.config.@x\nopenclash.config." + c.uci)
		cfg := filepath.Join(b.e.OpenClashDir, "config", "run.yaml")
		os.MkdirAll(filepath.Dir(cfg), 0o700)
		if c.cfg != "" {
			os.WriteFile(cfg, []byte(c.cfg), 0o600)
		}
		b.e.RuntimeActiveCfg = cfg
		if c.busy {
			b.put("bk/tx-state.json", "{}", 0o600)
		}
		if v, _ := b.check(t, nil, nil); strings.Contains(codes(v), "dns_ipv6_uci_mismatch") != c.want {
			t.Errorf("%s: checks %q", c.name, codes(v))
		}
	}
}

const missingShape = `{"schema_version":1,"state":"not_checked","cache_state":"missing","stale":false,"source":null,"probe_state":"not_run","checked_at":null,"mem_available_kib":null,"core":{"version":null,"flavor":"unknown"},"capabilities":{"smart":"unknown","anytls_out":"unknown","anytls_in":"unknown","trojan_in":"unknown","hysteria2":"unknown","direct_nameserver":"unknown"},"firewall":"unknown","counts":{"fatal":0,"warn":0,"info":0},"checks":[]}`

// envSchemaRe is the frozen schema of a present env object, byte for byte
// (test-side oracle; production renders from envTpl).
var envSchemaRe = regexp.MustCompile(strings.ReplaceAll(`^\{"schema_version":1,"state":"(ok|warn|bad)","cache_state":"present","stale":(true|false),`+
	`"source":"(doctor_env|sync)","probe_state":"(done|skipped_low_mem|skipped_busy|not_run)",`+
	`"checked_at":"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z","mem_available_kib":(null|0|[1-9][0-9]*),`+
	`"core":\{"version":(null|"v[0-9]+\.[0-9]+\.[0-9]+"),"flavor":"(meta|alpha|alpha_smart|unknown)"\},`+
	`"capabilities":\{"smart":C,"anytls_out":C,"anytls_in":C,"trojan_in":C,"hysteria2":C,"direct_nameserver":C\},`+
	`"firewall":"(fw3|fw4|none|unknown)","counts":\{"fatal":[0-9]+,"warn":[0-9]+,"info":[0-9]+\},`+
	`"checks":\[((\{"code":"[a-z][a-z0-9_]{1,47}","level":"(info|warn|fatal)"\},?)*)\]\}$`, "C", `"(supported|unsupported|unknown)"`))

// assertEnvSchema: whole-object schema, sorted closed-set checks with their
// fixed levels, counts and state consistent, at most 48 checks.
func assertEnvSchema(t *testing.T, line string) {
	t.Helper()
	if !envSchemaRe.MatchString(line) {
		t.Fatalf("env off-schema: %s", line)
	}
	var v envView
	json.Unmarshal([]byte(line), &v)
	lv := map[string]string{}
	for i, n := range envNames {
		lv[n] = envLevel(i)
	}
	var n [3]int
	for i, c := range v.Checks {
		if lv[c.Code] != c.Level || (i > 0 && v.Checks[i-1].Code >= c.Code) {
			t.Fatalf("checks not closed/sorted: %s", line)
		}
		n[strings.Index("fatalwarn info", c.Level)/5]++
	}
	st := map[bool]string{true: "bad", false: map[bool]string{true: "warn", false: "ok"}[n[1] > 0]}[n[0] > 0]
	if v.Counts.Fatal != n[0] || v.Counts.Warn != n[1] || v.Counts.Info != n[2] || v.State != st || len(v.Checks) > 48 {
		t.Fatalf("counts/state inconsistent: %s", line)
	}
}

// envNames / envLevel read the production table.
var envNames = func() (n []string) {
	for _, r := range strings.Split(envTable, "\n") {
		n = append(n, envCode(strings.Fields(r)))
	}
	return
}()

func envLevel(i int) string {
	return strings.Fields(strings.Split(envTable, "\n")[i])[0]
}

func TestEnvSummaryMissingAndCorruptShapes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "envcheck.json")
	show := func(now time.Time) string { return string(EnvSummary(p, now)) }
	if got := show(time.Now()); got != missingShape {
		t.Fatalf("missing shape:\n%s", got)
	}
	corruptShape := strings.Replace(missingShape, `"missing"`, `"corrupt"`, 1)
	rec := func(i int, v string) string {
		a := []string{"sync", "not_run", "2026-12-01T00:00:00Z", "5", "v1.19.34", "meta", "unsupported", "supported",
			"supported", "supported", "supported", "supported", "fw4", "20008", "null", "null", "-", "/nonexistent/core path"}
		if i >= 0 {
			a[i] = v
		}
		return strings.Join(a, " ")
	}
	for name, body := range map[string]string{
		"empty":          "",
		"json":           `{"schema_version":1}`,
		"short":          "sync not_run",
		"oversize":       rec(rCore, strings.Repeat("a", 16<<10)),
		"bad source":     rec(rSource, "<b>"),
		"bad probe":      rec(rProbe, "maybe"),
		"bad time":       rec(rAt, "2026-12-01T00:00:00+01:00"),
		"bad date":       rec(rAt, "2026-13-01T00:00:00Z"),
		"negative mem":   rec(rMem, "-1"),
		"padded mem":     rec(rMem, "05"),
		"mem injection":  rec(rMem, `1,"x":1`),
		"bad version":    rec(rVer, "v1.2"),
		"ver injection":  rec(rVer, `v1.19.2","x":"`),
		"bad flavor":     rec(rFlavor, "smart"),
		"bad capability": rec(rCaps, "yes"),
		"cap injection":  rec(rCaps+5, `supported","x":"`),
		"bad firewall":   rec(rFW, "fw5"),
		"unknown code":   rec(rMask, "200000000"),
		"mask not hex":   rec(rMask, "zz"),
		"mask padded":    rec(rMask, "020008"),
		"bad scan":       rec(rScan, "yes"),
		"bad size":       rec(rSize, "x"),
	} {
		os.WriteFile(p, []byte(body), 0o600)
		if got := show(time.Now()); got != corruptShape {
			t.Errorf("%s: %s", name, got)
		}
	}
	os.WriteFile(p, []byte(rec(-1, "")+"\n"), 0o600)
	want := `{"schema_version":1,"state":"bad","cache_state":"present","stale":false,"source":"sync","probe_state":"not_run","checked_at":"2026-12-01T00:00:00Z","mem_available_kib":5,"core":{"version":"v1.19.34","flavor":"meta"},"capabilities":{"smart":"unsupported","anytls_out":"supported","anytls_in":"supported","trojan_in":"supported","hysteria2":"supported","direct_nameserver":"supported"},"firewall":"fw4","counts":{"fatal":1,"warn":1,"info":0},"checks":[{"code":"core_missing","level":"fatal"},{"code":"mem_low","level":"warn"}]}`
	if got := show(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)); got != want {
		t.Fatalf("present:\n%s\nwant\n%s", got, want)
	}
	assertEnvSchema(t, want)
	if got := show(time.Date(2026, 12, 2, 0, 0, 1, 0, time.UTC)); !strings.Contains(got, `"stale":true`) {
		t.Fatal("older than 86400 s must be stale")
	}
}

// EnvRefresh: atomic 0600 file in a 0700 directory; the core size, mtime,
// scan and path stay private (never in the status view); a changed core
// marks stale.
func TestEnvRefreshWritesPrivateCacheAndStale(t *testing.T) {
	b := newEnvBox(t, allTools...)
	b.healthy()
	b.core("") // unreadable -v: the scan result is cached
	t.Setenv("PATH", b.bin)
	line, err := EnvRefresh(&b.e, false)
	assertEnvSchema(t, line)
	if err != nil || strings.Contains(line, b.root) {
		t.Fatalf("refresh: %v %s", err, line)
	}
	st, _ := os.Stat(b.e.EnvCheckCache)
	dst, _ := os.Stat(filepath.Dir(b.e.EnvCheckCache))
	if st.Mode().Perm() != 0o600 || dst.Mode().Perm() != 0o700 {
		t.Fatalf("modes %v %v", st.Mode(), dst.Mode())
	}
	if s := string(EnvSummary(b.e.EnvCheckCache, time.Now())); s != line {
		t.Fatalf("summary %s\nline %s", s, line)
	}
	raw, _ := os.ReadFile(b.e.EnvCheckCache)
	if !strings.HasSuffix(string(raw), " unsupported "+b.e.CoreBin+"\n") || strings.Count(string(raw), "\n") != 1 {
		t.Fatalf("cache layout: %q", raw)
	}
	os.WriteFile(b.e.CoreBin, []byte("#!/bin/sh\n# changed\n"), 0o755)
	if s := string(EnvSummary(b.e.EnvCheckCache, time.Now())); !strings.Contains(s, `"stale":true`) {
		t.Fatal("changed core binary must mark the cache stale")
	}
	if ents, _ := os.ReadDir(filepath.Dir(b.e.EnvCheckCache)); len(ents) != 1 {
		t.Fatalf("temp file left behind: %v", ents)
	}
}

// Separator safety, writer side: every value parsed from outside (core -v
// output, the opkg control file, meminfo, the previous cache record) either
// lands in the record as a closed-set token / canonical number or not at
// all, so the written record always splits back into exactly rN fields and
// status renders schema JSON. A core path with a control byte is never
// written (corrupt shape, error).
func TestEnvRejectInjectedFieldsOnWrite(t *testing.T) {
	for _, out := range []string{
		"Mihomo Meta v1.19.34 x\"y linux",
		"Mihomo Meta v1.19.34\tlinux\r\nalpha smart",
		"Mihomo v1.19.34 \x00\x01\x7f \"},\"x\":{\" |",
		"v1.19.34\nv1.19.1",
		"Mihomo Meta v01.19.34 linux", // non-canonical: version null, flavor unknown
		"Mihomo Meta 1.19.34 linux",
		"Mihomo Meta v1.19.34-rc1\" linux",
		"Mihomo Meta alpha-smart \t\r\n x y z",
		strings.Repeat("v9.9.9 ", 3000),
	} {
		b := newEnvBox(t, allTools...)
		b.healthy()
		b.core(out)
		b.put("usr/lib/opkg/info/luci-app-openclash.control", "Package: x\nVersion: 0.48.002 \t\"x\r\n", 0o600)
		os.WriteFile(filepath.Join(b.root, "meminfo"), []byte("MemAvailable: 1 2\t\"3 kB\n"), 0o600)
		os.MkdirAll(filepath.Dir(b.e.EnvCheckCache), 0o700)
		size, mtime := fileStamp(b.e.CoreBin) // same core: the prev scan field would be reused if it were in its set
		os.WriteFile(b.e.EnvCheckCache, []byte("sync not_run 2026-12-01T00:00:00Z null null meta unknown unknown unknown unknown unknown unknown fw4 0 "+size+" "+mtime+" x\"y\t "+b.e.CoreBin+"\n"), 0o600)
		line, err := EnvRefresh(&b.e, false)
		if err != nil {
			t.Fatalf("%q: %v", out, err)
		}
		assertEnvSchema(t, line)
		raw, _ := os.ReadFile(b.e.EnvCheckCache)
		rec := strings.TrimSuffix(string(raw), "\n")
		if f := strings.Split(rec, " "); len(f) != rN || strings.ContainsAny(rec, "\t\r\n\x00\"\\") || f[rCore] != b.e.CoreBin {
			t.Fatalf("%q: record %q", out, raw)
		}
		if s := string(EnvSummary(b.e.EnvCheckCache, time.Now())); s != line {
			t.Fatalf("%q: read back\n%s\nwant\n%s", out, s, line)
		}
	}
	b := newEnvBox(t, allTools...)
	b.healthy()
	for _, p := range []string{"core\nbin", "core\rbin", "core\tbin", "core\x01bin"} {
		b.e.CoreBin = filepath.Join(b.root, "oc", "core", p)
		os.WriteFile(b.e.CoreBin, []byte("#!/bin/sh\n"), 0o755)
		b.run.out[b.e.CoreBin] = "Mihomo Meta v1.19.34 linux"
		line, err := EnvRefresh(&b.e, false)
		if _, serr := os.Stat(b.e.EnvCheckCache); err == nil || !os.IsNotExist(serr) || line != strings.Replace(missingShape, `"missing"`, `"corrupt"`, 1) {
			t.Fatalf("%q: written or not corrupt (%v): %s", p, err, line)
		}
	}
	b.e.CoreBin = filepath.Join(b.root, "oc", "core", "clash meta") // spaces are fine: last field
	os.WriteFile(b.e.CoreBin, []byte("#!/bin/sh\n"), 0o755)
	b.run.out[b.e.CoreBin] = "Mihomo Meta v1.19.34 linux"
	if line, err := EnvRefresh(&b.e, false); err != nil || string(EnvSummary(b.e.EnvCheckCache, time.Now())) != line {
		t.Fatalf("core path with a space: %v", err)
	}
}

// Separator safety, read side: status only checks the record format and
// falls back to the corrupt shape on any wrong field count, separator,
// control byte, out-of-set token or overlong number; whatever the bytes,
// the output is one of the two constant shapes or a schema object.
func TestEnvSummaryMalformedRecordsFallBackToCorrupt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "envcheck.json")
	corrupt := strings.Replace(missingShape, `"missing"`, `"corrupt"`, 1)
	good := strings.Fields("sync not_run 2026-12-01T00:00:00Z 5 v1.19.34 meta unsupported supported supported supported supported supported fw4 20008 null null - /c")
	set := func(i int, v string) string {
		a := append([]string(nil), good...)
		a[i] = v
		return strings.Join(a, " ")
	}
	cases := []string{
		strings.Join(good[:rN-1], " "), strings.Join(good, " ") + "\n\n", strings.Join(good, "\t"), strings.Join(good, "  "),
		" " + strings.Join(good, " "), "\r" + strings.Join(good, " "), strings.Join(good, " ") + "\r", strings.Join(good, " ") + "\x00",
		set(rVer, "v1.19.34 x"), set(rVer, "v1.19.34\tx"), set(rVer, "v1.19.34\r"), set(rVer, "v1.19.034"), set(rVer, "1.19.34"),
		set(rFlavor, "meta\"},\"x\":{\""), set(rFlavor, "META"), set(rFlavor, ""), set(rMem, "12345678901234567"), set(rMem, "1e5"),
		set(rMem, "+5"), set(rAt, "2026-02-30T00:00:00Z"), set(rAt, "2026-12-01T00:00:60Z"), set(rAt, "2026-12-01t00:00:00z"),
		set(rCaps+2, "supported\\"), set(rFW, "fw4|fw3"), set(rMask, "1ffffffff0"), set(rMask, "2ffffffff"), set(rMask, "A"),
		set(rSize, "-1"), set(rTime, "0x10"), set(rScan, "unknown"), set(rCore, "/c\nx"), set(rCore, "/c\x7f"), set(rCore, "/c\x1b[0m"),
		set(rSource, "doctor_env\x00"), "\xef\xbb\xbf" + strings.Join(good, " "),
	}
	for _, body := range cases {
		os.WriteFile(p, []byte(body), 0o600)
		if got := string(EnvSummary(p, time.Now())); got != corrupt {
			t.Errorf("%q: %s", body, got)
		}
	}
	for _, body := range []string{set(rCore, "/a b\tc"), set(rCore, "")} {
		os.WriteFile(p, []byte(body), 0o600)
		if got := string(EnvSummary(p, time.Now())); body == set(rCore, "") && got == corrupt || body != set(rCore, "") && got != corrupt {
			t.Errorf("core path %q: %s", body, got)
		}
	}
	for _, body := range []string{set(rCore, "/a b c \"d\" é"), set(rMem, "1125899906842623"), set(rMask, "1ffffffff"), set(rVer, "null")} {
		os.WriteFile(p, []byte(body), 0o600)
		got := string(EnvSummary(p, time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)))
		var v map[string]any
		if json.Unmarshal([]byte(got), &v) != nil || strings.Contains(got, "/a b") {
			t.Fatalf("%q: %s", body, got)
		}
		assertEnvSchema(t, got)
	}
}

// The status renderer never escapes the record: any byte in any field
// yields valid JSON (fuzz over random single-field mutations).
func TestEnvSummaryNeverEscapesSchema(t *testing.T) {
	p := filepath.Join(t.TempDir(), "envcheck.json")
	good := strings.Fields("doctor_env done 2026-12-01T00:00:00Z null v0.0.0 alpha_smart unknown unsupported supported unknown unknown unsupported fw3 1ffffffff 0 0 supported /c")
	seed := uint32(1)
	for n := 0; n < 3000; n++ {
		a := append([]string(nil), good...)
		seed = seed*1664525 + 1013904223
		i := int(seed>>8) % rN
		v := []byte(a[i])
		for k := 0; k < 1+int(seed>>4)%3; k++ {
			seed = seed*1664525 + 1013904223
			v = append(v[:int(seed>>5)%(len(v)+1)], append([]byte{byte(seed >> 16)}, v[int(seed>>5)%(len(v)+1):]...)...)
		}
		a[i] = string(v)
		os.WriteFile(p, []byte(strings.Join(a, " ")), 0o600)
		got := string(EnvSummary(p, time.Now()))
		if !strings.Contains(got, `"cache_state":"corrupt"`) {
			assertEnvSchema(t, got)
		} else if !json.Valid([]byte(got)) {
			t.Fatalf("invalid JSON for %q", a)
		}
	}
}
