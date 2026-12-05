// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// Settled-health reasons (v1.5.0 PR A). A restore is reported healthy only
// when OpenClash stays enabled and running, one core keeps the same
// identity across a stable gap, runs the expected config, and its
// controller answers /version (with the bearer when a secret is set).
// OpenClash itself sets enable=0 when its core fails to start (start_fail,
// watchdog); homenet reports that and never writes enable=1 back.
const (
	ReasonDisabled   = "proxy_disabled_after_restore"
	ReasonNotRunning = "proxy_service_not_running"
	ReasonNoCore     = "core_not_running"
	ReasonAmbiguous  = "core_ambiguous"
	ReasonCfg        = "core_config_mismatch"
	ReasonUnstable   = "core_unstable"
	ReasonController = "controller_unreachable"
)

// settle defaults: 9 attempts, 5 s stable gap, 3 s between attempts (about
// 45-75 s worst case, inside the apply / rollback deadlines + wind-down).
const (
	settleAttempts = 9
	settleGap      = 5
	settlePause    = 3
)

// ResultReason is the task result reason of an engine exit: the settled-
// health reason of a failed recovery / rollback, else "".
func ResultReason(code int, e *Engine) string {
	if code == ExitRestoreF {
		return e.RecoveryReason
	}
	return ""
}

// settledHealthy runs the production check. One attempt: sample A, wait the
// stable gap, sample B, controller. A disabled OpenClash is terminal at once.
func (e *Engine) settledHealthy(ctx context.Context) bool {
	tries := intOr(e.Env.RecoveryHealthAttempts, settleAttempts)
	gap := intOr(e.Env.RecoveryHealthInterval, settleGap)
	reason := ""
	for i := 1; i <= tries; i++ {
		reason = e.settleOnce(ctx, gap)
		if reason == "" {
			e.RecoveryReason = ""
			e.Log("恢复后服务稳定：OpenClash 已启用并运行，核心身份在 " + strconv.Itoa(gap) + " 秒内保持不变，控制器可访问")
			return true
		}
		if reason == ReasonDisabled || ctx.Err() != nil {
			break
		}
		if i < tries {
			e.sleep(ctx, settlePause)
		}
	}
	e.RecoveryReason = reason
	e.Warn("恢复后服务未稳定（" + reason + "）：" + settleText(reason))
	return false
}

func (e *Engine) settleOnce(ctx context.Context, gap int) string {
	if r := e.settleService(ctx); r != "" {
		return r
	}
	a, r := e.settleSample(ctx)
	if r != "" {
		return r
	}
	if gap > 0 {
		e.sleep(ctx, gap)
	}
	if r := e.settleService(ctx); r != "" {
		return r
	}
	b, r := e.settleSample(ctx)
	if r != "" {
		return r
	}
	if a.PID != b.PID || a.Ticks != b.Ticks {
		return ReasonUnstable
	}
	return e.settleController(ctx, b.Cfg)
}

// settleService: fresh enable flag, then the procd instance state.
func (e *Engine) settleService(ctx context.Context) string {
	out, _, code, err := e.Run.Run(ctx, "uci", []string{"-q", "get", "openclash.config.enable"}, nil)
	if err == nil && code == 0 && strings.TrimSpace(string(out)) != "1" {
		return ReasonDisabled
	}
	if err != nil || code != 0 {
		return ReasonDisabled // an unreadable flag is never assumed enabled
	}
	out, _, code, err = e.Run.Run(ctx, "ubus", []string{"call", "service", "list", `{"name":"openclash"}`}, nil)
	if err != nil || code != 0 {
		return ReasonNotRunning
	}
	var sv struct {
		OpenClash struct {
			Instances map[string]struct {
				Running bool `json:"running"`
			} `json:"instances"`
		} `json:"openclash"`
	}
	if json.Unmarshal(out, &sv) != nil {
		return ReasonNotRunning
	}
	if in, ok := sv.OpenClash.Instances["openclash"]; !ok || !in.Running {
		return ReasonNotRunning
	}
	return ""
}

// settleSample is one /proc core identity, checked against config_path.
func (e *Engine) settleSample(ctx context.Context) (runtime.CoreIdentity, string) {
	var id runtime.CoreIdentity
	var tok string
	if e.SettleSample != nil {
		id, tok = e.SettleSample(ctx)
	} else {
		id, tok = runtime.Locate(ctx, e.ProbeEnv(true).Locate, true, "")
	}
	switch {
	case tok == "runtime_core_ambiguous":
		return id, ReasonAmbiguous
	case tok != "":
		return id, ReasonNoCore
	}
	out, _, code, err := e.Run.Run(ctx, "uci", []string{"-q", "get", "openclash.config.config_path"}, nil)
	if want := strings.TrimSpace(string(out)); err == nil && code == 0 && want != "" && filepath.Base(want) != filepath.Base(id.Cfg) {
		return id, ReasonCfg
	}
	return id, ""
}

// settleController calls GET /version on the controller of the running
// config. The bearer secret travels on curl's stdin only; a bare request is
// sent only when no secret is configured.
func (e *Engine) settleController(ctx context.Context, cfg string) string {
	p := e.ProbeEnv(true)
	ep, tok := p.ResolveEndpoints(ctx, cfg)
	if tok != "" || ep.CtrlConnectHost == "" || ep.CtrlPort < 1 {
		return ReasonController
	}
	head := []byte("\n")
	if ep.Secret != "" {
		head = []byte("Authorization: Bearer " + ep.Secret + "\n")
	}
	host := ep.CtrlConnectHost
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	out, _, _, _ := e.Run.Run(ctx, "curl", []string{"-q", "-s", "--connect-timeout", "3", "--max-time", "6", "--noproxy", "*",
		"--header", "@-", "--write-out", "\n%{http_code}", "--", "http://" + host + ":" + strconv.Itoa(ep.CtrlPort) + "/version"}, head)
	s := strings.TrimRight(string(out), "\n")
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if s != "200" {
		return ReasonController
	}
	return ""
}

func settleText(r string) string {
	switch r {
	case ReasonDisabled:
		return "OpenClash 在恢复后被自身停用（enable=0，通常是代理内核启动失败）；本工具不会自动重新启用，请检查内核与 Smart 设置后在插件中手动启动"
	case ReasonNotRunning:
		return "OpenClash 服务实例未在运行"
	case ReasonNoCore:
		return "未找到运行中的代理内核进程"
	case ReasonAmbiguous:
		return "同时存在多个代理内核进程"
	case ReasonCfg:
		return "运行中的内核未加载预期的配置文件"
	case ReasonUnstable:
		return "代理内核在观察期内重启（进程身份变化）"
	case ReasonController:
		return "代理内核控制器 /version 无响应"
	}
	return r
}
