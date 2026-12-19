package runtime

import (
	"context"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

func (p *ProbeEnv) checkEndpoints(ctx context.Context, pid string, ep *policy.Endpoints) bool {
	return p.CheckCoreListeners(ctx, pid, ep.CtrlConnectHost, strconv.Itoa(ep.CtrlPort), ep.MixedConnectHost, strconv.Itoa(ep.MixedPort))
}

// CheckCoreListeners ports check_core_listeners (homenet:1282-1398): the
// confirmed core pid must own a TCP LISTEN socket for both the controller and
// the mixed endpoint. Missing ss/netstat, empty output or hidden PID ownership
// are logged and accepted exactly like bash.
func (p *ProbeEnv) CheckCoreListeners(ctx context.Context, pid, cHost, cPort, mHost, mPort string) bool {
	if !isDigitStr(pid) {
		return true
	}
	tool := ""
	switch {
	case p.look("ss") != "":
		tool = "ss"
	case p.look("netstat") != "":
		tool = "netstat"
	default:
		p.Log("[probe] ss/netstat 不可用，凭已确认核心身份(pid=" + pid + ") + 活动配置 + 认证协议探测验收")
		return true
	}
	out, _, _, _ := p.Run.Run(ctx, tool, []string{"-tulnp"}, nil)
	raw := strings.TrimRight(string(out), "\n")
	if raw == "" {
		p.Log("[probe] " + tool + " 返回为空或权限受限，凭已确认核心身份(pid=" + pid + ") + 活动配置 + 认证协议探测验收")
		return true
	}
	chk := listenerCheck(tool, pid, cHost, cPort, mHost, mPort, raw, p.bindV6Only())
	switch {
	case chk == "OK":
		return true
	case chk == "NO_PID_VIS":
		p.Log("[probe] " + tool + " 未暴露 PID 归属，凭已确认核心身份(pid=" + pid + ") + 活动配置 + 认证协议探测验收")
		return true
	default:
		p.Warn("FAIL listener-ownership: " + tool + " 确认核心 pid=" + pid + " 未匹配监听所需协议/地址/端口 (" + strings.TrimPrefix(chk, "MISSING:") + ")")
		return false
	}
}

func (p *ProbeEnv) bindV6Only() string {
	path := p.BindV6OnlyPath
	if path == "" {
		path = "/proc/sys/net/ipv6/bindv6only"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "0"
	}
	if v := strings.TrimSpace(string(b)); v != "" {
		return v
	}
	return "0"
}

var (
	reSSPidAny      = regexp.MustCompile(`pid=[0-9]+`)
	reNetstatPidAny = regexp.MustCompile(`\b[0-9]+/`)
)

type ownedListener struct{ host, port string }

// listenerCheck is the inline python of check_core_listeners: returns OK,
// NO_PID_VIS or MISSING:<list>.
func listenerCheck(tool, pid, cHost, cPort, mHost, mPort, raw, bindv6only string) string {
	lines := pySplitLines(raw + "\n")
	visible := false
	for _, ln := range lines {
		if (tool == "ss" && reSSPidAny.MatchString(ln)) || (tool != "ss" && reNetstatPidAny.MatchString(ln)) {
			visible = true
			break
		}
	}
	if !visible {
		return "NO_PID_VIS"
	}
	owned := ownedListeners(tool, pid, lines)
	var missing []string
	if !endpointOwned(owned, cHost, cPort, bindv6only) {
		missing = append(missing, "controller("+cHost+":"+cPort+")")
	}
	if !endpointOwned(owned, mHost, mPort, bindv6only) {
		missing = append(missing, "mixed("+mHost+":"+mPort+")")
	}
	if len(missing) > 0 {
		return "MISSING:" + strings.Join(missing, ",")
	}
	return "OK"
}

func ownedListeners(tool, pid string, lines []string) []ownedListener {
	pat := regexp.MustCompile(`(?:^|\s)` + regexp.QuoteMeta(pid) + `/`)
	if tool == "ss" {
		pat = regexp.MustCompile(`pid=` + regexp.QuoteMeta(pid) + `(?:[,)]|$)`)
	}
	var owned []ownedListener
	for _, ln := range lines {
		if !pat.MatchString(ln) {
			continue
		}
		toks := strings.Fields(ln)
		if len(toks) == 0 || !strings.HasPrefix(strings.ToLower(toks[0]), "tcp") {
			continue
		}
		stateIdx, addrIdx, minToks := 1, 4, 5
		if tool == "netstat" {
			stateIdx, addrIdx, minToks = 5, 3, 6
		}
		if len(toks) < minToks || strings.ToUpper(toks[stateIdx]) != "LISTEN" {
			continue
		}
		la := toks[addrIdx]
		i := strings.LastIndexByte(la, ':')
		if i < 0 || !allDigits(la[i+1:]) {
			continue
		}
		lhost := strings.Trim(la[:i], "[]")
		if j := strings.IndexByte(lhost, '%'); j >= 0 {
			lhost = lhost[:j]
		}
		owned = append(owned, ownedListener{lhost, la[i+1:]})
	}
	return owned
}

func endpointOwned(owned []ownedListener, tHost, tPort, bindv6only string) bool {
	th := strings.Trim(strings.TrimSpace(tHost), "[]")
	if i := strings.IndexByte(th, '%'); i >= 0 {
		th = th[:i]
	}
	t, err := netip.ParseAddr(th)
	if err != nil {
		return false
	}
	for _, l := range owned {
		if l.port != tPort {
			continue
		}
		switch l.host {
		case "*":
			return true
		case "0.0.0.0":
			if t.Is4() {
				return true
			}
			continue
		case "::":
			if t.Is6() || (t.Is4() && bindv6only == "0") {
				return true
			}
			continue
		}
		la, err := netip.ParseAddr(l.host)
		if err != nil {
			continue
		}
		if la == t || (la.Is4In6() && la.Unmap() == t) {
			return true
		}
	}
	return false
}

// allDigits mirrors str.isdigit() for the ASCII ports ss/netstat print.
func allDigits(s string) bool { return isDigitStr(s) }

// pySplitLines mirrors str.splitlines() for \n, \r\n and \r terminators.
func pySplitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
