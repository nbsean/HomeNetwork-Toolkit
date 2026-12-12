package runtime

import (
	"context"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/inbound"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Read-only collectors for the v4 inbound block, run only by sync while it
// compiles (never by an rpcd read method). Every external call goes through
// a platform.Runner with a bounded timeout; nothing here writes anything,
// and nothing touches firewall/network configuration except to read it.

const collectTimeout = 10 * time.Second

// RouterAddrs runs `ubus call network.interface dump` and parses the
// router's own addresses. Any failure (ubus missing or failing, invalid
// JSON, no address) is an error: the caller must refuse the listeners.
func RouterAddrs(ctx context.Context, run platform.Runner) ([]netip.Prefix, error) {
	ctx, cancel := context.WithTimeout(ctx, collectTimeout)
	defer cancel()
	out, _, code, err := run.Run(ctx, "ubus", []string{"call", "network.interface", "dump"}, nil)
	if err != nil || code != 0 {
		return nil, inbound.ErrRouterAddrs
	}
	return inbound.ParseInterfaceDump(out)
}

var reCoreVersion = regexp.MustCompile(`\bv([0-9]+)\.([0-9]+)\.([0-9]+)\b`)

// CoreVersion runs `<core> -v` and returns "vX.Y.Z" ("" when the version
// cannot be read: the caller treats that as unknown, i.e. too old).
func CoreVersion(ctx context.Context, run platform.Runner, bin string) string {
	v, _ := coreVersionSmart(ctx, run, bin)
	return v
}

// CoreSmart (v2.0.0) is the Smart flavor of `<core> -v`: "yes" Smart / Oix
// build, "no" another build, "" when -v failed.
func CoreSmart(ctx context.Context, run platform.Runner, bin string) string {
	_, s := coreVersionSmart(ctx, run, bin)
	return s
}

// coreVersionSmart is CoreVersion plus the Smart flavor of the same `-v`
// ("yes" Smart / Oix build, "no" any other build, "" when -v failed), the
// test OpenClash's init uses before it downloads a Smart core.
func coreVersionSmart(ctx context.Context, run platform.Runner, bin string) (string, string) {
	v, s, _ := coreVersionDetails(ctx, run, bin)
	return v, s
}

func coreVersionDetails(ctx context.Context, run platform.Runner, bin string) (string, string, string) {
	ctx, cancel := context.WithTimeout(ctx, collectTimeout)
	defer cancel()
	out, _, code, err := run.Run(ctx, bin, []string{"-v"}, nil)
	if err != nil || code != 0 || len(out) == 0 {
		return "", "", ""
	}
	_, flavor := ParseCoreVersion(out)
	s := strings.ToLower(string(out))
	smart := "no"
	if strings.Contains(s, "smart") || strings.Contains(s, "oix") {
		smart = "yes"
	}
	m := reCoreVersion.FindStringSubmatch(string(out))
	if m == nil {
		return "", smart, flavor
	}
	return "v" + m[1] + "." + m[2] + "." + m[3], smart, flavor
}

// uciSmart reads (never writes) whether OpenClash enables Smart.
func uciSmart(ctx context.Context, run platform.Runner) bool {
	for _, k := range []string{"smart_enable", "auto_smart_switch", "core_type"} {
		out, _, code, err := run.Run(ctx, "uci", []string{"-q", "get", "openclash.config." + k}, nil)
		v := strings.TrimSpace(string(out))
		if err == nil && code == 0 && (v == "1" || v == "Smart") {
			return true
		}
	}
	return false
}

// WANPortsOpen reads (never writes) `uci -q show firewall` and returns the
// listener ports that no enabled wan-sourced redirect or ACCEPT rule
// mentions. A read failure returns ok=false: the caller only warns, since
// opening the port is always a manual step.
func WANPortsOpen(ctx context.Context, run platform.Runner, ports []int) (closed []int, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, collectTimeout)
	defer cancel()
	out, _, code, err := run.Run(ctx, "uci", []string{"-q", "show", "firewall"}, nil)
	if err != nil || code != 0 {
		return nil, false
	}
	open := wanOpenPorts(string(out))
	for _, p := range ports {
		if !open[p] {
			closed = append(closed, p)
		}
	}
	return closed, true
}

// wanOpenPorts parses `uci show firewall` lines of rule/redirect sections
// with src=wan, enabled, target ACCEPT/DNAT, and their dest_port/src_dport.
func wanOpenPorts(s string) map[int]bool {
	type sec struct {
		wan, off, accept bool
		ports            []string
	}
	secs := map[string]*sec{}
	for _, ln := range strings.Split(s, "\n") {
		k, v, found := strings.Cut(strings.TrimSpace(ln), "=")
		parts := strings.Split(k, ".")
		if !found || len(parts) != 3 || parts[0] != "firewall" {
			continue
		}
		v = strings.Trim(v, "'")
		x := secs[parts[1]]
		if x == nil {
			x = &sec{accept: true}
			secs[parts[1]] = x
		}
		switch parts[2] {
		case "src":
			x.wan = v == "wan"
		case "enabled":
			x.off = v == "0"
		case "target":
			x.accept = v == "ACCEPT" || v == "DNAT"
		case "dest_port", "src_dport":
			x.ports = append(x.ports, strings.Fields(v)...)
		}
	}
	open := map[int]bool{}
	for _, x := range secs {
		if !x.wan || x.off || !x.accept {
			continue
		}
		for _, p := range x.ports {
			markPorts(open, p)
		}
	}
	return open
}

func markPorts(open map[int]bool, p string) {
	lo, hi, rng := strings.Cut(strings.ReplaceAll(p, ":", "-"), "-")
	a, err1 := strconv.Atoi(lo)
	b, err2 := strconv.Atoi(hi)
	if !rng {
		b, err2 = a, err1
	}
	if err1 != nil || err2 != nil || b < a || b-a > 65535 {
		return
	}
	for n := a; n <= b; n++ {
		open[n] = true
	}
}

// CompileEnv collects the sync-time compile input: router addresses only
// when the intent has listeners (failing closed), the core version only
// when a core binary is installed (coreOK). warn receives the WAN ports no
// firewall rule opens (read-only check; nothing is ever written).
func CompileEnv(ctx context.Context, run platform.Runner, md compiler.Mode, coreBin string, coreOK bool, warn func(string)) (compiler.Env, error) {
	p := &featureProbe{bin: coreBin, test: &execProbe{coreBin}, memory: probeMemoryOK}
	return CompileEnvProbe(ctx, run, p, md, coreBin, coreOK, warn)
}

// inboundProbeCfgs are the in-memory listener probes of the protocols a
// Tier 0 capability check can vouch for (same configs as the env-check).
var inboundProbeCfgs = map[string]string{
	"anytls": "listeners:\n- {name: p, type: anytls, port: 1, listen: 127.0.0.1, users: {u: p}}\n",
	"trojan": "listeners:\n- {name: p, type: trojan, port: 1, listen: 127.0.0.1, users: [{username: u, password: p}]}\n",
}

// probeUUID is a synthetic, well-formed UUID (assembled so no UUID literal
// lives in the source tree).
var probeUUID = "11111111-2222-4333-" + "8444-555555555555"

// outboundProbeCfgs (v2.2.0) are the in-memory outbound probes of the self
// node features above the base core (compiler.OutboundFeatures): the same
// keys the compiler emits, synthetic values, a loopback server, no network.
var outboundProbeCfgs = map[string]string{
	"anytls":    "proxies:\n- {name: p, type: anytls, server: 127.0.0.1, port: 1, password: p, sni: probe.invalid}\n",
	"xhttp":     "proxies:\n- {name: p, type: vless, server: 127.0.0.1, port: 1, uuid: " + probeUUID + ", network: xhttp, tls: true, servername: probe.invalid, xhttp-opts: {path: /p, host: probe.invalid}}\n",
	"mlkem":     "proxies:\n- {name: p, type: vless, server: 127.0.0.1, port: 1, uuid: " + probeUUID + ", network: tcp, tls: true, servername: probe.invalid, client-fingerprint: chrome, reality-opts: {public-key: " + strings.Repeat("Q", 43) + ", short-id: 0123abcd, support-x25519mlkem768: true}}\n",
	"ca_sha256": "proxies:\n- {name: p, type: vless, server: 127.0.0.1, port: 1, uuid: " + probeUUID + ", network: ws, tls: true, servername: probe.invalid, fingerprint: " + strings.Repeat("ab", 32) + ", ws-opts: {path: /p}}\n",
}

// An unreadable version may require several outbound checks. Keep each
// synthetic proxy intact, with a distinct name and one shared proxies list.
// The cache binds the exact combined input, never an individual feature.
func probeOutbounds(ctx context.Context, probe CoreProbe, features []string) map[string]bool {
	if len(features) == 0 {
		return nil
	}
	result := make(map[string]bool, len(features))
	test := func(cfg string) (int, bool) {
		cx, cancel := context.WithTimeout(ctx, envProbeTimeout)
		defer cancel()
		return probe.Test(cx, []byte(cfg+"rules: [\"MATCH,DIRECT\"]\n"))
	}
	if len(features) > 1 {
		cfg := "proxies:\n"
		for _, feat := range features {
			row, ok := strings.CutPrefix(outboundProbeCfgs[feat], "proxies:\n- {name: p,")
			if !ok {
				return nil
			}
			cfg += "- {name: p_" + feat + "," + row
		}
		code, ran := test(cfg)
		if !ran || ctx.Err() != nil {
			return nil
		}
		if code == 0 {
			for _, feat := range features {
				result[feat] = true
			}
			return result
		}
		// A rejection must not mask which feature failed.
	}
	for _, feat := range features {
		if cfg, ok := outboundProbeCfgs[feat]; ok {
			code, ran := test(cfg)
			result[feat] = ran && code == 0
		}
	}
	return result
}

// CompileEnvProbe is CompileEnv with the core prober as a seam (nil = no
// probe, e.g. low memory). v1.5.0 PR A Tier 0: when the core version is
// unreadable (Smart / alpha), every inbound protocol above the base core is
// probed once with `-t`; the result feeds the compiler core gate.
func CompileEnvProbe(ctx context.Context, run platform.Runner, probe CoreProbe, md compiler.Mode, coreBin string, coreOK bool, warn func(string)) (compiler.Env, error) {
	env := compiler.Env{CoreChecked: coreOK}
	if coreOK {
		if p, ok := probe.(*featureProbe); ok && p.bin == coreBin && p.dir != "" {
			env.Core, env.CoreSmart = p.version(ctx, run)
		} else {
			env.Core, env.CoreSmart = coreVersionSmart(ctx, run, coreBin)
		}
		// read-only, and only when the Smart guard can fire (non-Smart core,
		// intent leaves smart_core to the router settings)
		env.UCISmart = env.CoreSmart == "no" && compiler.SmartSetting(md) == "" && uciSmart(ctx, run)
	}
	if coreOK && env.Core == "" && probe != nil {
		for _, proto := range compiler.ProbeProtocols(md) {
			cfg, ok := inboundProbeCfgs[proto]
			if !ok {
				continue
			}
			if env.InCaps == nil {
				env.InCaps = map[string]bool{}
			}
			cx, cancel := context.WithTimeout(ctx, envProbeTimeout)
			code, ran := probe.Test(cx, []byte(cfg+"rules: [\"MATCH,DIRECT\"]\n"))
			cancel()
			env.InCaps[proto] = ran && code == 0
		}
		// v2.2.0: the same for the self node features above the base core
		env.OutCaps = probeOutbounds(ctx, probe, compiler.OutboundFeatures(md))
	}
	ls := inbound.Listeners(md.Intent.Doc)
	if len(ls) == 0 {
		return env, nil
	}
	addrs, err := RouterAddrs(ctx, run)
	if err != nil {
		return env, err
	}
	env.RouterAddrs = addrs
	var public []int
	for _, l := range ls {
		if l.Mode == "public" {
			public = append(public, l.Port)
		}
	}
	if len(public) == 0 || warn == nil {
		return env, nil
	}
	closed, ok := WANPortsOpen(ctx, run, public)
	switch {
	case !ok:
		warn("无法只读检查防火墙（uci show firewall），WAN 端口须手动放行；本工具绝不修改防火墙")
	case len(closed) > 0:
		s := make([]string, len(closed))
		for i, p := range closed {
			s[i] = strconv.Itoa(p)
		}
		warn("WAN 端口 " + strings.Join(s, ",") + " 未见放行规则，须手动放行；本工具绝不修改防火墙")
	}
	return env, nil
}
