package runtime

import (
	"context"
	"os"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// PolicyEnv is the verify_runtime_policy seam set.
type PolicyEnv struct {
	Probe            ProbeEnv
	OpenClashDir     string
	SecDir           string
	RuntimeCoreSmart string // RUNTIME_CORE_SMART
}

const driftPrefix = "RUNTIME_POLICY_DRIFT: "

// VerifyRuntimePolicy ports verify_runtime_policy (homenet:1938-2518). The
// Ruby drift checker is policy.VerifyRuntimePolicy; Go needs no ruby, so the
// bash `ruby_unavailable` branch has no equivalent (blueprint §2.1.3 ruling).
// exp is the identity locked by the probe (zero value = none).
func (v PolicyEnv) VerifyRuntimePolicy(ctx context.Context, rendered string, exp CoreIdentity) bool {
	p := v.Probe
	rt, e := Locate(ctx, p.Locate, true, "")
	if e != "" {
		p.Warn(driftPrefix + "无法从运行核心进程定位生效配置文件（偏离字段: " + e + "）")
		return false
	}
	if p.Locate.RuntimeActiveCfg == "" && p.Locate.RuntimeProcCmd == "" && !(isDigitStr(rt.PID) && isDigitStr(rt.Ticks)) {
		p.Warn(driftPrefix + "运行态核心 PID/stat 无效（偏离字段: runtime_core_stat_unreadable）")
		return false
	}
	if isDigitStr(exp.PID) {
		if !(isDigitStr(exp.Ticks) && isDigitStr(rt.PID) && isDigitStr(rt.Ticks)) {
			p.Warn(driftPrefix + "跨阶段核心身份校验 stat 无效（偏离字段: runtime_core_stat_unreadable）")
			return false
		}
		if rt != exp {
			p.Warn(driftPrefix + "探活后策略校验前核心身份发生变化（偏离字段: runtime_core_identity_changed）")
			return false
		}
	}
	if !readableFile(rendered) || !readableFile(rt.Cfg) {
		p.Warn(driftPrefix + "运行态或渲染配置文件不可读（偏离字段: runtime_config_unreadable）")
		return false
	}
	if !v.driftClean(ctx, rendered, rt.Cfg) {
		return false
	}
	cur := func() (CoreIdentity, string) { return Locate(ctx, p.Locate, true, "") }
	if e := IdentityUnchanged(cur, rt); e != "" {
		p.Warn(driftPrefix + "运行态校验期间核心身份发生变化（偏离字段: " + e + "），触发回滚")
		return false
	}
	if isDigitStr(exp.PID) && rt != exp {
		p.Warn(driftPrefix + "运行态校验期间核心身份偏离探活锁（偏离字段: runtime_core_identity_changed），触发回滚")
		return false
	}
	return true
}

func readableFile(path string) bool {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func (v PolicyEnv) uciOr(ctx context.Context, key, def string) string {
	if s, ok := v.Probe.uciGet(ctx, key); ok {
		return s
	}
	return def
}

// SmartAllowed is the v3 smart gate (RUNTIME_CORE_SMART override, else UCI
// core_type=Smart | smart_enable=1 | auto_smart_switch=1) for the v4 check.
func (v PolicyEnv) SmartAllowed(ctx context.Context) bool { return v.smartAllowed(ctx) == "1" }

func (v PolicyEnv) smartAllowed(ctx context.Context) string {
	switch v.RuntimeCoreSmart {
	case "1":
		return "1"
	case "0":
		return "0"
	}
	if v.Probe.look("uci") == "" {
		return "0"
	}
	ct := v.uciOr(ctx, "openclash.config.core_type", "")
	se := v.uciOr(ctx, "openclash.config.smart_enable", "")
	ass := v.uciOr(ctx, "openclash.config.auto_smart_switch", "")
	if ct == "Smart" || se == "1" || ass == "1" {
		return "1"
	}
	return "0"
}

func (v PolicyEnv) driftClean(ctx context.Context, rendered, runtimeCfg string) bool {
	cn4, cn6, src := "0", "0", "mrs"
	if v.Probe.look("uci") != "" {
		cn4 = v.uciOr(ctx, "openclash.config.china_ip_route", "0")
		cn6 = v.uciOr(ctx, "openclash.config.china_ip6_route", "0")
		src = v.uciOr(ctx, "openclash.config.china_ip_route_domain_source", "mrs")
	}
	args := []string{rendered, runtimeCfg, v.OpenClashDir, v.SecDir, v.Probe.LandingFile, v.smartAllowed(ctx), cn4, cn6, src}
	res := policy.VerifyRuntimePolicy(args)
	errText, code := res.ErrText, res.Code
	if code == 0 {
		return true
	}
	line := strings.TrimRight(errText, "\n")
	if i := strings.LastIndex(line, "\n"); i >= 0 {
		line = line[i+1:]
	}
	if line == "" {
		line = driftPrefix + "生效运行配置与发布产物偏离（字段: unknown），触发回滚"
	}
	v.Probe.Warn(line)
	return false
}
