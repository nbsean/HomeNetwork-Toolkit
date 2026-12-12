package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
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
// the core path last). envRender is the one gate of both sides: the writer
// stores only a record it accepts, status renders the env object from envTpl
// or the corrupt shape, so only schema values are ever emitted; the core
// size/mtime, scan result and path stay private.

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
// are computed in EnvCheck by row index (constants below). Compact info
// rows name their code by a prefix ending in "_" ("_" = none): prefix +
// the argument with "-" and "|" as "_" + "_missing", e.g. "info dep_ p
// kmod-tun" is dep_kmod_tun_missing, "info _ t netstat|ss" netstat_ss_missing.
const envTable = `warn bash_missing t bash
warn ca_bundle_missing f ` + platform.HostCABundle + `
fatal core_exec_failed
fatal core_missing
info core_version_alpha
warn core_version_old
warn core_version_unreadable
warn curl_missing t curl
info dep_ p dnsmasq-full
info dep_ p ip-full
info dep_ p jsonfilter
info dep_ p kmod-tun
info dep_ p unzip
warn dns_ipv6_uci_mismatch
warn firewall_none
warn intent_protocol_unsupported
info _ t ip
warn mem_low
info _ t netstat|ss
info _ t nslookup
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

// envRecord is the record format (rSource .. rCore, one space between
// fields, 18 fields = the record layout version): closed sets, canonical
// integers (at most 16 digits), null or vX.Y.Z, a UTC timestamp, the 33-bit
// code mask in hex and last the core path (any bytes but control bytes,
// never emitted). A separator, control byte or out-of-set value anywhere
// fails the match.
// (envRecord + 6 x envRecordCap + envRecordTail).
const envRecord = `^(doctor_env|sync) (done|skipped_low_mem|skipped_busy|not_run) ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) ` +
	`(null|0|[1-9][0-9]{0,15}) (null|v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)) (meta|alpha|alpha_smart|unknown)`

const envRecordCap = ` (supported|unsupported|unknown)`

const envRecordTail = ` (fw3|fw4|none) (0|[1-9a-f][0-9a-f]{0,7}|1[0-9a-f]{8}) (null|0|[1-9][0-9]{0,15}) (null|0|[1-9][0-9]{0,15}) (-|supported|unsupported) ([^\x00-\x1f\x7f]*)$`

// envRecordRe is the compiled record gate (compiled once, not per render).
var envRecordRe = regexp.MustCompile(envRecord + strings.Repeat(envRecordCap, 6) + envRecordTail)

// envRecordOf joins the record fields; envRender(envRecordOf(a), ...) is the
// writer-side gate.
func envRecordOf(a []string) string { return strings.Join(a, " ") }

// envTpl is the env object: ${n} are record fields (tokens without "%"),
// then the % verbs are filled by envRender (state, stale, counts, checks).
const envTpl = `{"schema_version":1,"state":"%s","cache_state":"present","stale":%t,"source":"${1}",` +
	`"probe_state":"${2}","checked_at":"${3}","mem_available_kib":${4},"core":{"version":"${5}","flavor":"${6}"},` +
	`"capabilities":{"smart":"${7}","anytls_out":"${8}","anytls_in":"${9}","trojan_in":"${10}","hysteria2":"${11}",` +
	`"direct_nameserver":"${12}"},"firewall":"${13}","counts":{"fatal":%d,"warn":%d,"info":%d},"checks":[%s]}`

// envMissing is the constant not_checked shape; corrupt differs only in
// cache_state.
const envMissing = `{"schema_version":1,"state":"not_checked","cache_state":"missing","stale":false,"source":null,` +
	`"probe_state":"not_run","checked_at":null,"mem_available_kib":null,"core":{"version":null,"flavor":"unknown"},` +
	`"capabilities":{"smart":"unknown","anytls_out":"unknown","anytls_in":"unknown","trojan_in":"unknown",` +
	`"hysteria2":"unknown","direct_nameserver":"unknown"},"firewall":"unknown","counts":{"fatal":0,"warn":0,"info":0},"checks":[]}`

// envRender is the one record gate of both sides: the record line matches
// envRecord (format only: field count, separators, bounded lexical tokens)
// and the timestamp is a real date, or ok=false (corrupt). The env object is then
// expanded from the matched fields, so it is valid JSON holding only schema
// values whatever the input. The writer renders with a zero now (fresh) and
// writes only an ok record; status passes the clock (stale: older than
// 86,400 s or the core size/mtime changed, marked only).
func envRender(rec string, now time.Time) (string, bool) {
	re := envRecordRe
	m := re.FindStringSubmatch(rec)
	if m == nil {
		return "", false
	}
	a := m[1:]
	t, err := time.Parse(envLayout, a[rAt])
	if err != nil {
		return "", false
	}
	stale := false
	if !now.IsZero() {
		size, mtime := fileStamp(a[rCore])
		stale = now.Sub(t) > envStaleSecs*time.Second || size != a[rSize] || mtime != a[rTime]
	}
	mask, _ := strconv.ParseUint(a[rMask], 16, 33)
	var n [3]int
	ck, st := "", "ok"
	for i, row := range strings.Split(envTable, "\n") {
		if mask>>i&1 != 0 {
			f := strings.Fields(row)
			n[strings.Index("fatalwarn info", f[0])/5]++
			ck += `,{"code":"` + envCode(f) + `","level":"` + f[0] + `"}`
		}
	}
	if n[0] > 0 {
		st = "bad"
	} else if n[1] > 0 {
		st = "warn"
	}
	// No quoted schema value is ever the word null: unquote the null fields.
	out := strings.ReplaceAll(re.ReplaceAllString(rec, envTpl), `"null"`, `null`)
	return fmt.Sprintf(out, st, stale, n[0], n[1], n[2], strings.TrimPrefix(ck, ",")), true
}

// envCode is the code of an envTable row (its fields); a compact info row
// derives it from the prefix and the rule argument.
func envCode(f []string) string {
	if c := f[1]; c[len(c)-1] == '_' {
		return strings.TrimLeft(c, "_") + strings.Map(func(r rune) rune {
			if r == '-' || r == '|' {
				return '_'
			}
			return r
		}, f[3]) + "_missing"
	}
	return f[1]
}

// envCorrupt is the not_checked shape with cache_state corrupt.
func envCorrupt() string { return strings.Replace(envMissing, `"missing"`, `"corrupt"`, 1) }

// EnvSummary is the status-side reader: zero forks, zero writes. Missing
// cache: the constant shape; above 16 KiB or rejected by envRender: the
// same shape with cache_state corrupt.
func EnvSummary(path string, now time.Time) json.RawMessage {
	b, err := platform.ReadRegularFile(path, envCacheMax)
	if os.IsNotExist(err) {
		return json.RawMessage(envMissing)
	}
	s, ok := envRender(strings.TrimSuffix(string(b), "\n"), now)
	if err != nil || !ok {
		s = envCorrupt()
	}
	return json.RawMessage(s)
}

// fileStamp is the size and mtime of a file ("null" when absent; a pre-1970
// mtime counts as 0).
func fileStamp(p string) (string, string) {
	st, err := os.Stat(p)
	if err != nil {
		return "null", "null"
	}
	return strconv.FormatInt(st.Size(), 10), strconv.FormatInt(max(st.ModTime().Unix(), 0), 10)
}

// ParseCoreVersion reads `<core> -v` output: the semver (or "") and the
// flavor (alpha + smart -> alpha_smart, like OpenClash `-v | grep smart`).
// CoreVersion keeps returning only the semver ("" = unknown, coreGate).
//
// Alpha builds stay version "" (null) on purpose: their -v string carries a
// commit hash, not a release (fixtures "alpha-abc123", "alpha-smart-2c8c9e1"),
// and status.env schema v1 core.version is frozen to null or vX.Y.Z. Any
// vX.Y.Z made up from such a string would feed the capability table and
// core_version_old with a release the core is not, so the build is reported
// as flavor alpha / alpha_smart plus info core_version_alpha. An alpha string
// that does embed a release ("v1.19.10-alpha-smart-1a2b") already yields it.
func ParseCoreVersion(out []byte) (version, flavor string) {
	// canonical vX.Y.Z or "" (cached as null): never raw -v text
	if m := reCoreVersion.FindStringSubmatch(string(out)); m != nil && intent.CoreAtLeast(m[0], "v0.0.0") {
		version = m[0]
	}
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
func scanFile(path string, needle []byte, bufSize int) (found bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	buf := make([]byte, bufSize)
	keep := 0
	for err == nil && !found {
		var n int
		n, err = f.Read(buf[keep:])
		win := buf[:keep+n]
		found = bytes.Contains(win, needle)
		keep = min(len(needle)-1, len(win))
		copy(buf, win[len(win)-keep:])
	}
	f.Close()
	if found || err == io.EOF {
		err = nil
	}
	return
}

// runtimeDNSIPv6 reads dns.ipv6 from the running config in the block style
// OpenClash writes (top-level "dns:", two-space "  ipv6: <bool>"), line by
// line through one fixed 4 KiB buffer (never read whole); it stops at the
// first top-level key after "dns:" or at a line longer than the buffer.
// ok=false when absent, not a plain bool or not reached.
func runtimeDNSIPv6(path string) (v, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	var buf [4096]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(buf[:], len(buf)) // fixed: a longer line ends the scan (ok=false)
	in := false
	for sc.Scan() {
		l := strings.TrimRight(sc.Text(), " \r")
		if s, found := strings.CutPrefix(l, "  ipv6: "); in && found {
			s, _, _ = strings.Cut(s, " #")
			s = strings.TrimSpace(s)
			v, ok = s == "true", s == "true" || s == "false"
			break
		}
		if l != "" && l[0] != ' ' && l[0] != '#' {
			if in {
				break // the next top-level key closes the dns block
			}
			in = l == "dns:"
		}
	}
	f.Close()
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
	a := strings.Fields("sync not_run T null null unknown unknown unknown unknown unknown unknown unknown none M S Z - P")
	a[rAt], a[rCore] = now.UTC().Format(envLayout), e.CoreBin
	if probe != nil {
		a[rSource] = "doctor_env"
	}
	a[rSize], a[rTime] = fileStamp(e.CoreBin)
	var m envMask
	info := root + platform.HostOpkgInfo + "/"
	for i, row := range strings.Split(envTable, "\n") {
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
	// A known MemAvailable below envProbeMinKiB skips every core child, -v
	// included: its start-up peak is that of a -t probe (the core runtime,
	// ~68 MB VmHWM). Neutral like the -t skip: version null, flavor and
	// capabilities unknown, no core code; doctor --env reports the existing
	// probe_state (skipped_busy before skipped_low_mem, as below). An
	// unreadable meminfo still runs -v (only -t needs a known reading).
	lowMem := memOK && kib < envProbeMinKiB
	if !m.has(cCoreMissing) && lowMem && probe != nil {
		a[rProbe] = "skipped_low_mem"
		if busy {
			a[rProbe] = "skipped_busy"
		}
	}
	if !m.has(cCoreMissing) && !lowMem {
		var ver, flavor string
		if probe == nil && root == "" {
			ver, flavor = syncVersion(ctx, e.CoreBin)
		}
		if flavor == "" {
			cx, cancel := context.WithTimeout(ctx, envProbeTimeout)
			out, _, code, err := run.Run(cx, e.CoreBin, []string{"-v"}, nil)
			cancel()
			m.add(cCoreExec, err != nil || code != 0)
			ver, flavor = ParseCoreVersion(out)
		}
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
			// prev is read from disk: only a closed-set scan result is reused
			same := len(prev) == rN && prev[rScan] == capOf(prev[rScan] == "supported")
			for _, i := range [...]int{rSize, rTime, rCore} {
				same = same && prev[i] == a[i]
			}
			if same {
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
		case !memOK:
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
	// Note (v1.3 B3b / v1.4 P1, T-C): every outbound_core_version
	// requirement maps to anytls_out (B2 mapping), including an xhttp
	// transport or a ca_sha256 pin; their floor is the same v1.19.34, so
	// the finding is attributed to anytls_out even when no anytls node
	// exists. Attribution only; not changed here.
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
// It returns the env object. A record envRender rejects (e.g. a core path
// with a control byte) is never written: the corrupt shape and an error.
func EnvRefresh(e *platform.CLIEnv, probe bool) (string, error) {
	return EnvRefreshContext(context.Background(), e, probe)
}
func EnvRefreshContext(ctx context.Context, e *platform.CLIEnv, probe bool) (string, error) {
	var p CoreProbe
	if probe {
		p = &execProbe{e.CoreBin}
	}
	b, _ := platform.ReadRegularFile(e.EnvCheckCache, envCacheMax)
	a := EnvCheck(ctx, platform.ExecRunner{}, p, e, "", strings.SplitN(strings.TrimSuffix(string(b), "\n"), " ", rN), time.Now())
	line, ok := envRender(envRecordOf(a), time.Time{})
	if !ok {
		return envCorrupt(), os.ErrInvalid
	}
	err := platform.EnsurePrivateDir(filepath.Dir(e.EnvCheckCache))
	if err == nil {
		err = platform.WritePrivateFile(e.EnvCheckCache, []byte(envRecordOf(a)+"\n"))
	}
	return line, err
}
