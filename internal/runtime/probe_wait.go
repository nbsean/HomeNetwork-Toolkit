package runtime

import (
	"context"
	"strconv"
)

// WaitReady ports wait_for_controller_and_providers (homenet:1886-1936):
// best effort, always returns; settle/timeout are the raw
// APPLY_SETTLE_SECS / APPLY_READY_TIMEOUT values (defaults 12 / 30).
func (p ProbeEnv) WaitReady(ctx context.Context, explicitCfg, settleRaw, timeoutRaw string) {
	settle, timeout := atoiDefault(settleRaw, 12), atoiDefault(timeoutRaw, 30)
	if settle <= 0 || timeout <= 0 {
		return
	}
	r := &probeRun{p: p, ctx: ctx}
	if !r.curlQuiet() {
		return
	}
	for elapsed := 0; elapsed < timeout; elapsed += 2 {
		if ctx.Err() != nil {
			return
		}
		if r.readyOnce(explicitCfg) {
			p.Log("控制面板与订阅源 Provider 已就绪（额外等待 " + strconv.Itoa(elapsed) + "s）")
			return
		}
		p.sleep(2)
	}
	p.Warn("等待控制面板与订阅源 Provider 就绪超时（" + strconv.Itoa(timeout) + "s），继续执行正式双路探活判定")
}

// atoiDefault mirrors `${VAR:-def}` + `^[0-9]+$` (non-numeric → -1, which
// the caller treats like bash's early return).
func atoiDefault(raw string, def int) int {
	if raw == "" {
		return def
	}
	if !isDigitStr(raw) {
		return -1
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return -1
	}
	return n
}

func (r *probeRun) curlQuiet() bool {
	bin := r.p.ProbeCurlBin
	if bin == "" {
		bin = r.p.look("curl")
	}
	if bin == "" || !isExecutable(bin) {
		return false
	}
	r.curl = bin
	return true
}

func (r *probeRun) readyOnce(explicitCfg string) bool {
	quiet := r.p
	quiet.Log, quiet.Warn = func(string) {}, func(string) {}
	id, e := Locate(r.ctx, quiet.Locate, quiet.InApply, explicitCfg)
	if e != "" {
		return false
	}
	ep, e := quiet.ResolveEndpoints(r.ctx, id.Cfg)
	if e != "" || !quiet.CheckCoreListeners(r.ctx, id.PID, ep.CtrlConnectHost, strconv.Itoa(ep.CtrlPort), ep.MixedConnectHost, strconv.Itoa(ep.MixedPort)) {
		return false
	}
	auth := []byte("\n")
	if ep.Secret != "" {
		auth = []byte("Authorization: Bearer " + ep.Secret + "\n")
	}
	bind := ep.CtrlConnectHost + ":" + strconv.Itoa(ep.CtrlPort)
	code, _ := r.curlCall(auth, "-q", "-s", "--connect-timeout", "2", "--max-time", "4", "--noproxy", "*",
		"--header", "@-", "--write-out", "\n%{http_code}", "--", "http://"+bind+"/version")
	if code != "200" {
		return false
	}
	code, body := r.curlCall(auth, "-q", "-s", "--connect-timeout", "2", "--max-time", "5", "--noproxy", "*",
		"--header", "@-", "--write-out", "\n%{http_code}", "--", "http://"+bind+"/providers/proxies")
	if code != "200" {
		return false
	}
	if r.p.V4 { // v4 providers are sub_<id> (FW2 F3)
		ok, _, _ := subSummary(body)
		return ok || r.p.NoSubs
	}
	_, _, total, _ := providerSummary(body)
	return total > 0
}
