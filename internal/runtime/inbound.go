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
	ctx, cancel := context.WithTimeout(ctx, collectTimeout)
	defer cancel()
	out, _, code, err := run.Run(ctx, bin, []string{"-v"}, nil)
	if err != nil || code != 0 {
		return ""
	}
	m := reCoreVersion.FindStringSubmatch(string(out))
	if m == nil {
		return ""
	}
	return "v" + m[1] + "." + m[2] + "." + m[3]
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
	env := compiler.Env{CoreChecked: coreOK}
	if coreOK {
		env.Core = CoreVersion(ctx, run, coreBin)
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
