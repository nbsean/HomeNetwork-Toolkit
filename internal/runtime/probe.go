package runtime

import (
	"context"
	"os"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// probeRun is the state of one probe_once pass (homenet:1401-1718). Every
// PASS/FAIL/NOT_RUN line is byte-identical to the bash reference.
type probeRun struct {
	p        ProbeEnv
	ctx      context.Context
	cfg      string
	id       CoreIdentity
	ep       policy.Endpoints
	curl     string
	auth     []byte // "Authorization: Bearer <secret>\n" or "\n"; stdin only
	ctrlBind string
	allOK    bool
	curlRC   int
}

// ProbeOnce ports probe_once. On success it returns the locked core
// identity (pid/ticks/cfg) that verify_runtime_policy must re-check.
func (p ProbeEnv) ProbeOnce(ctx context.Context, explicitCfg string) (CoreIdentity, bool) {
	if p.InApply {
		p.Groups = nil
	}
	r := &probeRun{p: p, ctx: ctx, allOK: true}
	if !r.locateAndService(explicitCfg) || !r.endpoints() {
		return CoreIdentity{}, false
	}
	if !p.CheckCoreListeners(ctx, r.id.PID, r.ep.CtrlConnectHost, strconv.Itoa(r.ep.CtrlPort), r.ep.MixedConnectHost, strconv.Itoa(r.ep.MixedPort)) {
		return CoreIdentity{}, false
	}
	if !r.curlAvailable() {
		return CoreIdentity{}, false
	}
	if r.ep.Secret != "" {
		r.auth = []byte("Authorization: Bearer " + r.ep.Secret + "\n")
	} else {
		r.auth = []byte("\n")
	}
	ctrlOK := r.controller()
	var apBody string
	if p.Groups != nil {
		if !ctrlOK {
			return CoreIdentity{}, false
		}
		r.activeGroups()
	} else {
		r.egress()
		r.dns()
		if !ctrlOK {
			p.Warn("NOT_RUN airport-providers: controller unavailable")
			p.Warn("NOT_RUN direct: controller unavailable")
			p.Warn("NOT_RUN relay: controller unavailable")
			return CoreIdentity{}, false
		}
		direct, relay, selfHosted := r.pickNodes()
		apBody = r.subProviders(!p.InApply && selfHosted)
		if p.DatapathVerify {
			r.datapath()
		}
		r.nodes(direct, relay)
		if !r.allOK && !p.quietAttrib {
			r.attribute(apBody) // B2
		}
	}
	cur := func() (CoreIdentity, string) { return Locate(ctx, p.Locate, p.InApply, "") }
	if e := IdentityUnchanged(cur, r.id); e != "" {
		p.Warn("FAIL service: 探活期间运行核心身份发生变化 (" + e + ")")
		return CoreIdentity{}, false
	}
	if !r.allOK {
		return CoreIdentity{}, false
	}
	if p.SubNodes != nil && p.Groups == nil {
		p.SubNodes(SubNodeCounts(apBody))
	}
	return r.id, true
}

// ProbeConnectivity ports probe_connectivity: PROBE_ATTEMPTS passes with a
// 2 s pause between them.
func (p ProbeEnv) ProbeConnectivity(ctx context.Context, cfg string) (CoreIdentity, bool) {
	if p.Groups != nil && !p.InApply {
		// A manual request consumes the whole per-group budget in one pass.
		// Retrying it would also repeat every successful group.
		return p.ProbeOnce(ctx, cfg)
	}
	tries := p.Attempts
	for i := 1; i <= tries; i++ {
		p.Log("[probe " + strconv.Itoa(i) + "/" + strconv.Itoa(tries) + "] 执行真实数据面双路探活...")
		q := p
		q.quietAttrib = i < tries // B3: attribute the last failed attempt only
		if id, ok := q.ProbeOnce(ctx, cfg); ok {
			return id, true
		}
		if i < tries {
			p.sleep(2)
		}
	}
	return CoreIdentity{}, false
}

func (r *probeRun) locateAndService(explicitCfg string) bool {
	p := r.p
	id, e := Locate(r.ctx, p.Locate, false, explicitCfg)
	if e != "" {
		p.Warn("FAIL config/service: 无法定位已确认核心与活动配置 (" + e + ")")
		return false
	}
	r.id, r.cfg = id, id.Cfg
	if st, err := os.Stat(r.cfg); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
		p.Log("PASS config (" + r.cfg + ")")
	} else {
		p.Warn("FAIL config: 目标配置不存在或为空 (" + r.cfg + ")")
		return false
	}
	svc := isDigitStr(id.PID)
	if !svc && p.ProbeServiceCmd != "" {
		_, code := platform.RunShell(r.ctx, p.ProbeServiceCmd)
		svc = code == 0
	} else if !svc {
		_, _, code, err := p.Run.Run(r.ctx, "pgrep", []string{"-fa", "clash_meta|mihomo|/etc/openclash/clash"}, nil)
		svc = err == nil && code == 0
	}
	if !svc {
		p.Warn("FAIL service: 未检测到运行中的 clash_meta/mihomo 进程")
		return false
	}
	p.Log("PASS service (pid=" + id.PID + ")")
	return true
}

func (r *probeRun) endpoints() bool {
	p := r.p
	ep, e := p.ResolveEndpoints(r.ctx, r.cfg)
	if e != "" {
		p.Warn("FAIL endpoints: 活动配置监听端点非法 (" + e + ")")
		return false
	}
	if ep.CtrlConnectHost == "" || ep.MixedConnectHost == "" ||
		ep.CtrlPort < 1 || ep.CtrlPort > 65535 || ep.MixedPort < 1 || ep.MixedPort > 65535 {
		p.Warn("FAIL endpoints: 端点或端口校验失败")
		return false
	}
	r.ep = ep
	r.ctrlBind = ep.CtrlConnectHost + ":" + strconv.Itoa(ep.CtrlPort)
	p.Log("[probe] 端点选定 controller=" + r.ctrlBind + "(cfg=" + ep.CtrlCfg + ") mixed=" + ep.MixedConnectHost + ":" + strconv.Itoa(ep.MixedPort))
	return true
}

func (r *probeRun) curlAvailable() bool {
	bin := r.p.ProbeCurlBin
	if bin == "" {
		bin = r.p.look("curl")
	}
	if bin == "" || !isExecutable(bin) {
		for _, s := range []string{"controller", "mixed-port/egress", "direct", "relay"} {
			r.p.Warn("NOT_RUN " + s + ": curl missing")
		}
		return false
	}
	r.curl = bin
	return true
}

func isExecutable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().Perm()&0o111 != 0
}

// curlCall runs curl without a shell and splits the `--write-out
// '\n%{http_code}'` tail exactly like bash `${resp##*$'\n'}` /
// `${resp%$'\n'*}` after command-substitution newline stripping.
func (r *probeRun) curlCall(stdin []byte, args ...string) (code, body string) {
	out, _, rc, err := r.p.Run.Run(r.ctx, r.curl, args, stdin)
	r.curlRC = rc
	if err != nil {
		r.curlRC = -1
	}
	resp := strings.TrimRight(string(out), "\n")
	i := strings.LastIndexByte(resp, '\n')
	if i < 0 {
		return resp, resp
	}
	return resp[i+1:], resp[:i]
}

// ctrlGet calls the controller API with the bearer header on stdin only.
func (r *probeRun) ctrlGet(url string) (string, string) {
	return r.curlCall(r.auth, "-q", "-s", "--connect-timeout", "3", "--max-time", "9", "--noproxy", "*",
		"--header", "@-", "--write-out", "\n%{http_code}", "--", url)
}

func orZeros(code string) string {
	if len(code) != 3 || !isDigitStr(code) {
		return "000"
	}
	return code
}

func (r *probeRun) controller() bool {
	code, _ := r.ctrlGet("http://" + r.ctrlBind + "/version")
	if code == "200" && r.curlRC == 0 {
		r.p.Log("PASS controller")
		return true
	}
	r.p.Warn("FAIL controller: HTTP=" + orZeros(code))
	r.allOK = false
	return false
}

func (r *probeRun) egress() {
	proxy := "http://" + r.ep.MixedConnectHost + ":" + strconv.Itoa(r.ep.MixedPort)
	args := []string{"-q", "-s", "--connect-timeout", "3", "--max-time", "9", "--noproxy", "", "--proxy", proxy}
	var stdin []byte
	if r.ep.ProxyAuth != "" {
		stdin = []byte(policy.CurlProxyUserLine(r.ep.ProxyAuth) + "\n")
		args = append(args, "-K", "-")
	}
	args = append(args, "--write-out", "\n%{http_code}", "--", r.p.ProbeURL)
	code, _ := r.curlCall(stdin, args...)
	if r.curlRC == 0 && code == "204" {
		r.p.Log("PASS mixed-port/egress")
		return
	}
	reason := ""
	if r.curlRC != 0 {
		reason = " stage=" + ServiceError(r.curlRC)
	}
	r.p.Warn("FAIL mixed-port/egress: HTTP=" + orZeros(code) + reason)
	r.allOK = false
}

// CheckNetwork checks the router resolver and the real authenticated mixed
// listener. It deliberately does not require a direct or relay role to exist.
func (p ProbeEnv) CheckNetwork(ctx context.Context, cfg, pid string) bool {
	r := probeRun{p: p, ctx: ctx, cfg: cfg, allOK: true}
	if !r.endpoints() || !p.CheckCoreListeners(ctx, pid, r.ep.CtrlConnectHost, strconv.Itoa(r.ep.CtrlPort), r.ep.MixedConnectHost, strconv.Itoa(r.ep.MixedPort)) || !r.curlAvailable() {
		return false
	}
	r.dns()
	r.egress()
	return ctx.Err() == nil && r.allOK
}

// ServiceError reports a bounded transport category, never curl output.
func ServiceError(rc int) string {
	switch rc {
	case 5, 6:
		return "dns"
	case 28:
		return "timeout"
	case -1:
		return "unavailable"
	case 35:
		return "tls"
	case 51, 60, 77, 90:
		return "certificate"
	}
	return "connect"
}
