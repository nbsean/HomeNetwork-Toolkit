package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Environment check (PR-ENV-CHECK, status.env schema_version 1, frozen).
// EnvCheck runs only from `homenet doctor --env` (serial -t probes) and at
// the end of sync (no probes); EnvRefresh writes the private cache
// atomically. EnvSummary is the only status-side entry: it reads the cache,
// never forks and never writes. Every emitted value is an ASCII enum, an
// integer or a UTC timestamp; all wording lives in LuCI.
//
// The cache is one record line of space separated fields (rSource .. rCore,
// the core path last). Status checks every field against its closed set
// (envSets) and renders the env object from envTpl, so only schema fields
// are ever emitted; the core size/mtime, scan result and path stay private.

const (
	envLayout       = "2006-01-02T15:04:05Z"
	envCacheMax     = 16 << 10
	envStaleSecs    = 86400
	envMemLowKiB    = 24576 // == doctor MEM_WARN_MB 24: availMB < 24 <=> kib < 24576
	envProbeMinKiB  = 49152 // below 48 MiB every -t probe is skipped (neutral)
	envProbeTimeout = 5 * time.Second
	envScanBuf      = 32 << 10 // fixed streaming buffer (32-64 KiB)
)

// envTable is the frozen closed set of checks[].code, one row per code in
// byte order (checks come out sorted): fixed level, code and an optional
// rule ("t" every listed tool missing on PATH, "f" host file missing, "d"
// host directory missing, "p" opkg package missing). Codes without a rule
// are computed in EnvCheck by row index (constants below).
const envTable = `warn bash_missing t bash
warn ca_bundle_missing f ` + platform.HostCABundle + `
fatal core_exec_failed
fatal core_missing
info core_version_alpha
warn core_version_old
warn core_version_unreadable
warn curl_missing t curl
info dep_dnsmasq_full_missing p dnsmasq-full
info dep_ip_full_missing p ip-full
info dep_jsonfilter_missing p jsonfilter
info dep_kmod_tun_missing p kmod-tun
info dep_unzip_missing p unzip
warn dns_ipv6_uci_mismatch
warn firewall_none
warn intent_protocol_unsupported
info ip_missing t ip
warn mem_low
info netstat_ss_missing t netstat|ss
info nslookup_missing t nslookup
fatal openclash_config_missing
fatal openclash_init_missing
fatal openclash_not_installed
info openclash_version_untested
warn overlay_space_low
info pkg_db_unreadable d ` + platform.HostOpkgInfo + `
warn ruby_missing p ruby
warn ruby_yaml_missing p ruby-yaml
warn smart_enabled_unsupported
warn tmp_space_low
warn tproxy_module_missing
warn ubus_missing t ubus
fatal uci_missing t uci`

const (
	cCoreExec       = 2
	cCoreMissing    = 3
	cCoreAlpha      = 4
	cCoreOld        = 5
	cCoreUnreadable = 6
	cDNSIPv6        = 13
	cFirewallNone   = 14
	cIntentProto    = 15
	cMemLow         = 17
	cOCConfig       = 20
	cOCInit         = 21
	cOCNotInstalled = 22
	cOCVersion      = 23
	cOverlayLow     = 24
	cRuby           = 26
	cRubyYAML       = 27
	cSmart          = 28
	cTmpLow         = 29
	cTproxy         = 30
)

// Record fields.
const (
	rSource = iota
	rProbe
	rAt
	rMem
	rVer
	rFlavor
	rCaps // smart, anytls_out, anytls_in, trojan_in, hysteria2, direct_nameserver
	rFW   = rCaps + 6
	rMask = rFW + 1
	rSize = rMask + 1
	rTime = rSize + 1
	rScan = rTime + 1
	rCore = rScan + 1
	rN    = rCore + 1
)

// envClass is each record field's class; envAllowed lists the closed sets
// as "|<class>:<value>|" tokens. T (UTC timestamp), N (null or canonical
// decimal), V (null or vX.Y.Z), H (mask of the 33 codes, hex) and P (core
// path, never emitted) are checked in envValid.
const envClass = "SQTNVFCCCCCCWHNNXP"

const envAllowed = "|S:doctor_env|S:sync|Q:done|Q:skipped_low_mem|Q:skipped_busy|Q:not_run|F:meta|F:alpha|F:alpha_smart|" +
	"F:unknown|C:supported|C:unsupported|C:unknown|W:fw3|W:fw4|W:none|X:-|X:supported|X:unsupported|"

// envTpl is the env object; \x01..\x13 are filled by envRender in order.
const envTpl = "{\"schema_version\":1,\"state\":\"\x01\",\"cache_state\":\"present\",\"stale\":\x02,\"source\":\"\x03\"," +
	"\"probe_state\":\"\x04\",\"checked_at\":\"\x05\",\"mem_available_kib\":\x06,\"core\":{\"version\":\x07,\"flavor\":\"\x08\"}," +
	"\"capabilities\":{\"smart\":\"\x09\",\"anytls_out\":\"\x0a\",\"anytls_in\":\"\x0b\",\"trojan_in\":\"\x0c\",\"hysteria2\":\"\x0d\"," +
	"\"direct_nameserver\":\"\x0e\"},\"firewall\":\"\x0f\",\"counts\":{\"fatal\":\x10,\"warn\":\x11,\"info\":\x12},\"checks\":[\x13]}"

// envMissing is the constant not_checked shape; corrupt differs only in
// cache_state.
const envMissing = `{"schema_version":1,"state":"not_checked","cache_state":"missing","stale":false,"source":null,` +
	`"probe_state":"not_run","checked_at":null,"mem_available_kib":null,"core":{"version":null,"flavor":"unknown"},` +
	`"capabilities":{"smart":"unknown","anytls_out":"unknown","anytls_in":"unknown","trojan_in":"unknown",` +
	`"hysteria2":"unknown","direct_nameserver":"unknown"},"firewall":"unknown","counts":{"fatal":0,"warn":0,"info":0},"checks":[]}`

// envRender renders a valid record as the env object.
func envRender(a []string, stale bool) string {
	mask, _ := strconv.ParseUint(a[rMask], 16, 33)
	var n [3]int
	ck, st := "", "ok"
	for i, row := range strings.Split(envTable, "\n") {
		if mask>>i&1 != 0 {
			f := strings.Fields(row)
			k := strings.Index("fatalwarn info", f[0]) / 5
			n[k]++
			ck += `,{"code":"` + f[1] + `","level":"` + f[0] + `"}`
		}
	}
	if n[0] > 0 {
		st = "bad"
	} else if n[1] > 0 {
		st = "warn"
	}
	ver := a[rVer]
	if ver != "null" {
		ver = `"` + ver + `"`
	}
	v := append([]string{st, strconv.FormatBool(stale), a[rSource], a[rProbe], a[rAt], a[rMem], ver}, a[rFlavor:rMask]...)
	out := envTpl
	for i, x := range append(v, strconv.Itoa(n[0]), strconv.Itoa(n[1]), strconv.Itoa(n[2]), strings.TrimPrefix(ck, ",")) {
		out = strings.Replace(out, string(rune(i+1)), x, 1)
	}
	return out
}

// envValid checks a record against envClass / envAllowed.
func envValid(a []string) bool {
	if len(a) != rN {
		return false
	}
	for i, x := range a {
		ok := strings.Contains(envAllowed, "|"+envClass[i:i+1]+":"+x+"|")
		switch envClass[i] {
		case 'T':
			t, err := time.Parse(envLayout, x)
			ok = err == nil && t.Format(envLayout) == x
		case 'N':
			n, err := strconv.ParseUint(x, 10, 50)
			ok = x == "null" || err == nil && strconv.FormatUint(n, 10) == x
		case 'V':
			ok = x == "null" || intent.CoreAtLeast(x, "v0.0.0")
		case 'H':
			n, err := strconv.ParseUint(x, 16, 33)
			ok = err == nil && strconv.FormatUint(n, 16) == x
		case 'P':
			ok = true
		}
		if !ok {
			return false
		}
	}
	return true
}

// EnvSummary is the status-side reader: zero forks, zero writes. Missing
// cache: the constant shape; above 16 KiB or any field outside its closed
// set: the same shape with cache_state corrupt. stale: older than 86,400 s
// or the core binary size/mtime changed since the check (marked only).
func EnvSummary(path string, now time.Time) json.RawMessage {
	b, err := platform.ReadRegularFile(path, envCacheMax)
	if os.IsNotExist(err) {
		return json.RawMessage(envMissing)
	}
	a := strings.SplitN(strings.TrimSuffix(string(b), "\n"), " ", rN)
	if err != nil || !envValid(a) {
		return json.RawMessage(strings.Replace(envMissing, `"missing"`, `"corrupt"`, 1))
	}
	t, _ := time.Parse(envLayout, a[rAt])
	size, mtime := fileStamp(a[rCore])
	return json.RawMessage(envRender(a, now.Sub(t) > envStaleSecs*time.Second || size != a[rSize] || mtime != a[rTime]))
}

// fileStamp is the size and mtime of a file ("null" when absent).
func fileStamp(p string) (string, string) {
	st, err := os.Stat(p)
	if err != nil {
		return "null", "null"
	}
	return strconv.FormatInt(st.Size(), 10), strconv.FormatInt(st.ModTime().Unix(), 10)
}

// ParseCoreVersion reads `<core> -v` output: the semver (or "") and the
// flavor (alpha + smart -> alpha_smart, like OpenClash `-v | grep smart`).
// CoreVersion keeps returning only the semver ("" = unknown, coreGate).
func ParseCoreVersion(out []byte) (version, flavor string) {
	version = reCoreVersion.FindString(string(out))
	s := strings.ToLower(string(out))
	alpha := strings.Contains(s, "alpha")
	switch {
	case alpha && strings.Contains(s, "smart"):
		return version, "alpha_smart"
	case alpha:
		return version, "alpha"
	case version != "":
		return version, "meta"
	}
	return version, "unknown"
}

// CoreProbe is the probe seam: run the core once with an in-memory -t
// config (exit code; ok=false on start failure or timeout).
type CoreProbe interface {
	Test(ctx context.Context, cfg []byte) (code int, ok bool)
}

type execProbe struct{ bin string }

// Test runs `<bin> -t -config <base64>` with the low-memory Go runtime
// knobs of the core precheck.
func (p *execProbe) Test(ctx context.Context, cfg []byte) (int, bool) {
	r := platform.ExecRunner{Env: append(os.Environ(), "GOGC=10", "GOMEMLIMIT=24MiB", "GOMAXPROCS=1")}
	_, _, code, err := r.Run(ctx, p.bin, []string{"-t", "-config", base64.StdEncoding.EncodeToString(cfg)}, nil)
	return code, err == nil
}

// envProbeCfgs are the in-memory -t probes for the first five capabilities
// (smart, anytls_out, anytls_in, trojan_in, hysteria2), never on disk.
const envProbeCfgs = "proxy-groups:\n- {name: p, type: smart, proxies: [DIRECT]}\n" +
	"\x00proxies:\n- {name: p, type: anytls, server: 127.0.0.1, port: 1, password: p}\n" +
	"\x00listeners:\n- {name: p, type: anytls, port: 1, listen: 127.0.0.1, users: {u: p}}\n" +
	"\x00listeners:\n- {name: p, type: trojan, port: 1, listen: 127.0.0.1, users: [{username: u, password: p}]}\n" +
	"\x00proxies:\n- {name: p, type: hysteria2, server: 127.0.0.1, port: 1, password: p}\n"

// scanFile reports whether needle occurs in the file, streaming it through
// one fixed buffer; consecutive windows overlap by len(needle)-1 bytes so a
// match across a read boundary is never lost. The file is never read whole.
func scanFile(path string, needle []byte, bufSize int) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	buf := make([]byte, bufSize)
	keep := 0
	for {
		n, err := f.Read(buf[keep:])
		win := buf[:keep+n]
		if bytes.Contains(win, needle) {
			return true, nil
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		keep = min(len(needle)-1, len(win))
		copy(buf, win[len(win)-keep:])
	}
}

// runtimeDNSIPv6 streams the running config for dns.ipv6 in the block
// style OpenClash writes (top-level "dns:", two-space "  ipv6: <bool>");
// ok=false when absent or not a plain bool.
func runtimeDNSIPv6(path string) (v, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 1<<20)
	in := false
	for sc.Scan() {
		l := strings.TrimRight(sc.Text(), " ")
		if l != "" && l[0] != ' ' && l[0] != '#' {
			in = l == "dns:"
		}
		if s, found := strings.CutPrefix(l, "  ipv6: "); in && found {
			s, _, _ = strings.Cut(s, " #")
			s = strings.TrimSpace(s)
			return s == "true", s == "true" || s == "false"
		}
	}
	return
}

// envMask is the finding set; add is the single entry for a finding.
type envMask uint64

//go:noinline
func (m *envMask) add(c int, bad bool) {
	if bad {
		*m |= 1 << c
	}
}

func (m envMask) has(c int) bool { return m>>c&1 != 0 }

//go:noinline
func look(n string) bool { return platform.LookPath(n) != "" }

//go:noinline
func freeLow(path string, mib int) bool {
	s, err := platform.Statfs(path)
	return err == nil && s.AvailableBytes>>20 < uint64(mib)
}

//go:noinline
func capOf(b bool) string {
	if b {
		return "supported"
	}
	return "unsupported"
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// EnvCheck runs the read-only environment check and returns the record.
// probe == nil is the sync refresh (no -t probes, probe_state not_run);
// otherwise doctor --env. root prefixes the fixed OpenWrt host paths (""
// in production); prev is the previous record (scan reuse for an
// unchanged core binary).
func EnvCheck(ctx context.Context, run platform.Runner, probe CoreProbe, e *platform.CLIEnv, root string, prev []string, now time.Time) []string {
	u := "unknown"
	a := []string{"sync", "not_run", now.UTC().Format(envLayout), "null", "null", u, u, u, u, u, u, u, "none", "", "", "", "-", e.CoreBin}
	if probe != nil {
		a[rSource] = "doctor_env"
	}
	a[rSize], a[rTime] = fileStamp(e.CoreBin)
	var m envMask
	info := root + platform.HostOpkgInfo + "/"
	rows := strings.Split(envTable, "\n")
	for i, row := range rows {
		f := append(strings.Fields(row), "", "")
		bad := f[2] == "t"
		for _, n := range strings.Split(f[3], "|") {
			bad = bad && !look(n)
		}
		m.add(i, bad || (f[2] == "f" && !isRegular(root+f[3])) || (f[2] == "d" && !isDir(root+f[3])) ||
			(f[2] == "p" && isDir(info) && !isRegular(info+f[3]+".control")))
	}
	if m.has(cRuby) { // ruby-yaml only matters with ruby present
		m &^= 1 << cRubyYAML
	}
	mod := "xt_TPROXY"
	if look("fw4") {
		a[rFW], mod = "fw4", "nft_tproxy"
	} else if look("iptables") {
		a[rFW] = "fw3"
	}
	ko, _ := filepath.Glob(root + platform.HostLibModules + "/*/" + mod + ".ko")
	m.add(cFirewallNone, a[rFW] == "none")
	m.add(cTproxy, a[rFW] != "none" && !exists(root+platform.HostSysModule+"/"+mod) && len(ko) == 0)
	cfg := platform.Load()
	_, mem, memOK := cfg.Meminfo()
	kib, err := strconv.ParseUint(mem, 10, 50)
	if memOK = memOK && err == nil; memOK {
		a[rMem] = strconv.FormatUint(kib, 10)
	}
	m.add(cMemLow, memOK && kib < envMemLowKiB)
	ocDir, initOK := isDir(e.OpenClashDir), isExecutable(e.OpenClashInit)
	m.add(cOCNotInstalled, !ocDir && !initOK)
	m.add(cOCInit, ocDir && !initOK)
	m.add(cOCConfig, (ocDir || initOK) && !isRegular(root+platform.HostUCIOpenClash))
	m.add(cOverlayLow, freeLow(root+platform.HostOverlayDir, e.MinFreeMiB+8))
	m.add(cTmpLow, freeLow(root+platform.HostTmpDir, 16))
	b, _ := platform.ReadRegularFile(info+"luci-app-openclash.control", 8<<10)
	_, ocv, _ := strings.Cut(string(b), "\nVersion: ")
	ov := reCoreVersion.FindStringSubmatch("v" + ocv) // 0.48.002 -> 0, 48, 002
	m.add(cOCVersion, ov != nil && !intent.CoreAtLeast("v"+ov[1]+"."+ov[2]+"."+strconv.Itoa(atoi(ov[3])), "v0.48.2"))
	busy := exists(e.BackupDir+"/pending") || exists(e.BackupDir+"/tx-state.json")

	// Core: -v, the version table, the direct-nameserver scan (only without
	// a version) and, for doctor --env, the serial -t probes.
	caps := a[rCaps:rFW]
	m.add(cCoreMissing, a[rSize] == "null" || !isExecutable(e.CoreBin))
	if !m.has(cCoreMissing) {
		cx, cancel := context.WithTimeout(ctx, envProbeTimeout)
		out, _, code, err := run.Run(cx, e.CoreBin, []string{"-v"}, nil)
		cancel()
		m.add(cCoreExec, err != nil || code != 0)
		ver, flavor := ParseCoreVersion(out)
		if m.has(cCoreExec) {
			ver, flavor = "", u
		}
		a[rFlavor] = flavor
		if ver != "" {
			a[rVer] = ver
			for i, want := range [...]string{"v1.19.34", "v1.19.34", "v1.19.3", "v1.19.2", "v1.19.2"} {
				caps[i+1] = capOf(intent.CoreAtLeast(ver, want))
			}
		}
		m.add(cCoreOld, ver != "" && !intent.CoreAtLeast(ver, intent.BaseCore()))
		m.add(cCoreUnreadable, ver == "" && flavor == u && !m.has(cCoreExec))
		m.add(cCoreAlpha, ver == "" && flavor != u)
		if flavor != u {
			caps[0] = capOf(flavor == "alpha_smart")
		}
		if ver == "" && !m.has(cCoreExec) {
			if len(prev) == rN && prev[rSize] == a[rSize] && prev[rTime] == a[rTime] && prev[rCore] == e.CoreBin {
				a[rScan] = prev[rScan]
			}
			if a[rScan] == "-" {
				if found, err := scanFile(e.CoreBin, []byte("direct-nameserver"), envScanBuf); err == nil {
					a[rScan] = capOf(found)
				}
			}
			caps[5] = strings.Replace(a[rScan], "-", u, 1)
		}
		switch {
		case probe == nil || m.has(cCoreExec):
		case busy:
			a[rProbe] = "skipped_busy"
		case !memOK || kib < envProbeMinKiB:
			a[rProbe] = "skipped_low_mem"
		default:
			a[rProbe] = "done"
			for i, cf := range strings.Split(envProbeCfgs, "\x00") {
				cx, cancel := context.WithTimeout(ctx, envProbeTimeout)
				code, ok := probe.Test(cx, []byte(cf+"rules: [\"MATCH,DIRECT\"]\n"))
				cancel()
				caps[i] = u
				if ok {
					caps[i] = capOf(code == 0)
				}
			}
		}
	}
	m.add(cSmart, caps[0] == "unsupported" && (e.RuntimeCoreSmart == "1" || (e.RuntimeCoreSmart != "0" &&
		(cfg.UCIGet("core_type") == "Smart" || cfg.UCIGet("smart_enable") == "1" || cfg.UCIGet("auto_smart_switch") == "1"))))
	// intent_protocol_unsupported: the capability behind the protocol that
	// raises the v4 core requirement (anytls out/in, trojan in) is unsupported.
	md := compiler.DetectMode(platform.EtcDir())
	need, code := compiler.CoreRequirement(md)
	ci := 2 // anytls_in
	if need == "v1.19.3" {
		ci = 3 // trojan_in
	}
	if code == "outbound_core_version" {
		ci = 1 // anytls_out
	}
	m.add(cIntentProto, md.V4() && code != "" && caps[ci] == "unsupported")
	// A5(e): UCI ipv6_dns (never ipv6_enable) against the running dns.ipv6,
	// only without a transaction, with a located running config and both
	// values parsable; v4 also compares ipv6_dns with the intent derivation.
	if v6 := cfg.UCIGet("ipv6_dns"); !busy && (v6 == "0" || v6 == "1") {
		id, errTok := Locate(ctx, LocateEnv{e.OpenClashDir, e.CoreBin, e.RuntimeActiveCfg, e.RuntimeProcCmd, e.RuntimeProcRoot, e.ProbeServiceCmd != ""}, false, "")
		v, ok := runtimeDNSIPv6(id.Cfg)
		m.add(cDNSIPv6, errTok == "" && ok && (v != (v6 == "1") || (md.V4() && v6 != compiler.UCIIPv6(md))))
	}
	a[rMask] = strconv.FormatUint(uint64(m), 16)
	return a
}

// EnvRefresh runs EnvCheck (with the -t probes when probe is true) and
// replaces the cache atomically (directory 0700 when created, file 0600).
// It returns the env object.
func EnvRefresh(e *platform.CLIEnv, probe bool) (string, error) {
	var p CoreProbe
	if probe {
		p = &execProbe{e.CoreBin}
	}
	b, _ := platform.ReadRegularFile(e.EnvCheckCache, envCacheMax)
	a := EnvCheck(context.Background(), platform.ExecRunner{}, p, e, "", strings.SplitN(strings.TrimSuffix(string(b), "\n"), " ", rN), time.Now())
	err := os.MkdirAll(filepath.Dir(e.EnvCheckCache), 0o700)
	if err == nil && !strings.ContainsRune(e.CoreBin, '\n') {
		err = platform.WritePrivateFile(e.EnvCheckCache, []byte(strings.Join(a, " ")+"\n"))
	}
	return envRender(a, false), err
}
