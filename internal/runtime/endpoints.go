package runtime

import (
	"context"
	"encoding/hex"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// ProbeEnv carries the CLI env seams used by the native probe.
type ProbeEnv struct {
	Locate          LocateEnv
	Run             platform.Runner
	SecretsFile     string
	LandingFile     string
	ProbeURL        string
	ProbeCurlBin    string
	ProbeServiceCmd string // CLI only (blueprint §2.1.4); empty in rpcd/task
	NodeRetries     string // NODE_PROBE_RETRIES raw value ("" = default 2)
	Attempts        int    // PROBE_ATTEMPTS
	DatapathVerify  bool
	InApply         bool
	V4              bool   // T-C V2-2: v4 mode (sub_* providers, HomeNet-v4.yaml)
	NoSubs          bool   // B2: v4 intent with 0 `airports` (pure self-hosted)
	BindV6OnlyPath  string // default /proc/sys/net/ipv6/bindv6only
	Log, Warn       func(string)
	Sleep           func(seconds int)
	Look            func(name string) string // PATH lookup; nil = platform.LookPath
	// Attrib (B4) receives the B2 attribution as structured data: the
	// egress chain (<= 3 hops) and per sub_* provider {name, nodes,
	// status}. Names and counts only; nil = log lines only.
	Attrib func(chain []string, providers []any)
	// Groups (B4 task_start_probe scope=active): when set, the node phase
	// probes only the current selection ("now") of each named group, one
	// delay call each, instead of the direct/relay checks.
	Groups      []string
	quietAttrib bool // B3: not the last attempt, no B2 attribution
}

func (p ProbeEnv) look(name string) string {
	if p.Look != nil {
		return p.Look(name)
	}
	return platform.LookPath(name)
}

func (p ProbeEnv) sleep(sec int) {
	if p.Sleep != nil {
		p.Sleep(sec)
		return
	}
	time.Sleep(time.Duration(sec) * time.Second)
}

// ResolveEndpoints ports resolve_runtime_endpoints: YAML endpoint fields,
// local-interface proof for private addresses, controller secret and UCI
// proxy auth fallbacks. On error the token is the bash _EP_ERR value.
func (p ProbeEnv) ResolveEndpoints(ctx context.Context, cfg string) (policy.Endpoints, string) {
	ep, errTok := policy.ResolveEndpoints(cfg)
	if errTok != "" {
		return policy.Endpoints{}, errTok
	}
	if ep.CtrlCls == "private" || ep.MixedCls == "private" {
		if e := p.localityError(ctx, ep); e != "" {
			return policy.Endpoints{}, e
		}
	}
	if ep.Secret == "" && !ep.CtrlWildcard && isRegular(p.SecretsFile) {
		ep.Secret = policy.ControllerSecret(p.SecretsFile)
	}
	if ep.ProxyAuth == "" {
		ep.ProxyAuth = p.uciProxyAuth(ctx)
	}
	return ep, ""
}

func (p ProbeEnv) uciGet(ctx context.Context, key string) (string, bool) {
	if p.look("uci") == "" {
		return "", false
	}
	out, _, code, err := p.Run.Run(ctx, "uci", []string{"-q", "get", key}, nil)
	if err != nil || code != 0 {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

func (p ProbeEnv) uciProxyAuth(ctx context.Context) string {
	if p.look("uci") == "" {
		return ""
	}
	if v, _ := p.uciGet(ctx, "openclash.@authentication[0].enabled"); v != "1" {
		return ""
	}
	u, _ := p.uciGet(ctx, "openclash.@authentication[0].username")
	pw, _ := p.uciGet(ctx, "openclash.@authentication[0].password")
	if u == "" || pw == "" || strings.ContainsAny(u+pw, "\r\n") {
		return ""
	}
	return u + ":" + pw
}

// localAddrs collects local interface addresses from ip/ifconfig/procfs in
// the bash order. ok=false when no source was usable.
type localAddrs struct {
	ips    map[string]bool
	iface  map[[2]string]bool
	usable bool
}

func (l *localAddrs) add(raw, iface string) {
	s := strings.Trim(strings.TrimSpace(raw), "[]")
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return
	}
	n := a.String()
	l.ips[n] = true
	if iface != "" {
		l.iface[[2]string{iface, n}] = true
	}
}

var (
	reInetAny   = regexp.MustCompile(`\binet6?\s+([^\s/]+)`)
	reIfcfgPats = []*regexp.Regexp{
		regexp.MustCompile(`inet\s+addr:([^\s/]+)`),
		regexp.MustCompile(`\binet\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)`),
		regexp.MustCompile(`inet6\s+addr:\s*([^\s/]+)`),
		regexp.MustCompile(`\binet6\s+([^\s/]+)`),
	}
	reFibIP = regexp.MustCompile(`\|--\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s*$`)
)

func (p ProbeEnv) collectLocal(ctx context.Context) localAddrs {
	l := localAddrs{ips: map[string]bool{}, iface: map[[2]string]bool{}}
	if out, _, code, err := p.Run.Run(ctx, "ip", []string{"-o", "addr", "show"}, nil); err == nil && code == 0 && strings.TrimSpace(string(out)) != "" {
		l.usable = true
		for _, ln := range strings.Split(string(out), "\n") {
			toks := strings.Fields(ln)
			iface := ""
			if len(toks) >= 2 {
				iface, _, _ = strings.Cut(toks[1], "@")
			}
			if m := reInetAny.FindStringSubmatch(ln); m != nil {
				l.add(m[1], iface)
			}
		}
	}
	if !l.usable {
		p.collectIfconfig(ctx, &l)
	}
	collectIfInet6(&l)
	collectFibTrie(&l)
	return l
}

func (p ProbeEnv) collectIfconfig(ctx context.Context, l *localAddrs) {
	out, _, code, err := p.Run.Run(ctx, "ifconfig", nil, nil)
	if err != nil || code != 0 || strings.TrimSpace(string(out)) == "" {
		return
	}
	l.usable = true
	cur := ""
	for _, ln := range strings.Split(string(out), "\n") {
		if ln != "" && ln[0] != ' ' && ln[0] != '\t' {
			cur = strings.TrimRight(strings.Fields(ln)[0], ":")
		}
		for _, re := range reIfcfgPats {
			if m := re.FindStringSubmatch(ln); m != nil {
				l.add(m[1], cur)
			}
		}
	}
}

func collectIfInet6(l *localAddrs) {
	b, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return
	}
	l.usable = true
	for _, ln := range strings.Split(string(b), "\n") {
		toks := strings.Fields(ln)
		if len(toks) == 0 || len(toks[0]) != 32 {
			continue
		}
		raw, err := hex.DecodeString(toks[0])
		if err != nil {
			continue
		}
		iface := ""
		if len(toks) >= 6 {
			iface = toks[5]
		}
		l.add(netip.AddrFrom16([16]byte(raw)).String(), iface)
	}
}

func collectFibTrie(l *localAddrs) {
	b, err := os.ReadFile("/proc/net/fib_trie")
	if err != nil {
		return
	}
	l.usable = true
	last := ""
	for _, ln := range strings.Split(string(b), "\n") {
		if m := reFibIP.FindStringSubmatch(ln); m != nil {
			last = m[1]
		} else if strings.Contains(ln, "/32 host LOCAL") && last != "" {
			l.add(last, "")
		}
	}
}

func (l localAddrs) hostError(raw, code string) string {
	s := strings.Trim(strings.TrimSpace(raw), "[]")
	zone := ""
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s, zone = s[:i], s[i+1:]
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return code
	}
	n := a.String()
	if !l.ips[n] {
		return code
	}
	if zone != "" && !l.iface[[2]string{zone, n}] {
		return code
	}
	return ""
}

func (p ProbeEnv) localityError(ctx context.Context, ep policy.Endpoints) string {
	l := p.collectLocal(ctx)
	if !l.usable || len(l.ips) == 0 {
		return "endpoint_locality_unverifiable"
	}
	if ep.CtrlCls == "private" {
		if e := l.hostError(ep.CtrlConnectHost, "controller_host_not_local"); e != "" {
			return e
		}
	}
	if ep.MixedCls == "private" {
		if e := l.hostError(ep.MixedConnectHost, "mixed_host_not_local"); e != "" {
			return e
		}
	}
	return ""
}
