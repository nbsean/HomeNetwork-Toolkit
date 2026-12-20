package surface

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// cmdDoctor is the read-only health check: memory / OOM, listen boundary
// and firewall, DNS, nodes, rule sets, network (route / MTU / TCP 443) and
// the security baseline. Platform tools run shell-free. Always exit 0
// (findings are warnings). `doctor --offline` skips the TCP 443 check;
// `doctor --env` is the separate environment check (cli_doctor_env.go).
func cmdDoctor(c *cli, args []string) int {
	offline := false
	switch {
	case len(args) == 1 && args[0] == "--env":
		return envRefresh(context.Background(), c, true)
	case len(args) == 1 && args[0] == "--offline":
		offline = true
	case len(args) > 0:
		c.err("用法: homenet doctor [--offline | --env]")
		return 1
	}
	env := platform.LoadCLIEnv()
	ctx := context.Background()
	c.log("=== [doctor] 一键只读体检（内存 / 端口与防火墙 / DNS / 节点 / 规则集 / 网络 / 安全）===")
	doctorMemory(c, env)
	doctorOOM(ctx, c)
	live := doctorConfig(c, env)
	ports, controller := doctorListen(c, live)
	doctorFirewall(ctx, c, ports, controller)
	doctorDNS(c, live)
	doctorNodes(ctx, c, env)
	doctorRules(c, env)
	refreshDoctorLine(c)
	doctorNetwork(ctx, c, offline)
	doctorSecurity(c)
	c.log("体检完成。")
	return 0
}

// toolRun runs a platform tool without a shell; ok = started and exit 0.
func toolRun(ctx context.Context, name string, args ...string) (string, bool) {
	out, _, code, err := platform.ExecRunner{}.Run(ctx, name, args, nil)
	return string(out), err == nil && code == 0
}

// textLines splits like grep sees a file: a trailing newline ends the last
// line rather than starting an empty one.
func textLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

func atoiOr0(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}

// doctorMemory ports step 1a (homenet:2768-2778, awk on /proc/meminfo).
func doctorMemory(c *cli, env platform.CLIEnv) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	var total, avail string
	for _, l := range textLines(string(b)) {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = f[1]
		case "MemAvailable:":
			avail = f[1]
		}
	}
	totalMB, availMB := atoiOr0(total)/1024, atoiOr0(avail)/1024
	c.log("[内存] 总量 " + strconv.Itoa(totalMB) + " MiB / 可用 " + strconv.Itoa(availMB) + " MiB（告警线 " + env.MemWarnMB + " MiB）")
	if availMB > 0 && availMB < atoiOr0(env.MemWarnMB) {
		c.warn("可用内存偏低（< " + env.MemWarnMB + " MiB），请检查 cache.db 与内核占用！")
	}
}

// doctorOOM ports step 1b (dmesg | grep -ciE ...).
func doctorOOM(ctx context.Context, c *cli) {
	if !platform.CommandExists("dmesg") {
		return
	}
	out, _ := toolRun(ctx, "dmesg")
	oomRe := regexp.MustCompile(`(?i)out of memory|oom-killer|killed process`)
	n := 0
	for _, l := range textLines(out) {
		if oomRe.MatchString(l) {
			n++
		}
	}
	if n > 0 {
		c.warn("[OOM] dmesg 检测到 " + strconv.Itoa(n) + " 条 OOM 相关记录！")
		return
	}
	c.log("[OOM] dmesg 计数：0")
}

func orUnset(s string) string {
	if s == "" {
		return "未配置"
	}
	return s
}

// Use the same UCI + process evidence as the status page. A file left
// behind by a previous OpenClash run is not evidence of a running copy.
func doctorConfig(c *cli, env platform.CLIEnv) string {
	cfg := platform.Load()
	cfg.OpenClashDir = env.OpenClashDir
	source := cfg.ResolveAuditConfig()
	_, loaded := cfg.RunningCore(source)
	if loaded == "" {
		c.log("[配置来源] 未确认内核加载路径，仅检查 HomeNet 生成配置。")
		return compiler.ConfigPath(env.ConfigDir)
	}
	if loaded == source {
		c.log("[配置来源] 内核直接加载的配置。")
	} else {
		c.log("[配置来源] OpenClash 运行副本。")
	}
	return loaded
}

// doctorListen: the listen boundary of the selected config (controller /
// mixed-port bind, secret strength), returning the port alternation used
// by the firewall check.
func doctorListen(c *cli, live string) (string, int) {
	ports := "9090|7890|7892|7895|7874"
	if !regularFile(live) {
		return ports, 0
	}
	ep, tok := policy.ResolveEndpoints(live)
	if tok != "" {
		c.warn("[监听边界] 无法解析所选配置（" + tok + "）")
		return ports, 0
	}
	set := map[int]bool{9090: true, 7890: true, 7892: true, 7895: true, 7874: true}
	for _, p := range []int{ep.CtrlPort, ep.MixedPort} {
		if p > 0 {
			set[p] = true
		}
	}
	var ps []int
	for p := range set {
		ps = append(ps, p)
	}
	sort.Ints(ps)
	strs := make([]string, len(ps))
	for i, p := range ps {
		strs[i] = strconv.Itoa(p)
	}
	c.log("[监听边界] external-controller=" + orUnset(ep.CtrlCfg) + " | bind-address=" + orUnset(ep.MixedBindCfg))
	if ep.CtrlPort > 0 {
		dir := platform.LoadPaths().ProcDir
		c.log("[管理口] 本机 TCP " + strconv.Itoa(ep.CtrlPort) + " · IPv4 " + listenScope(dir+"/net/tcp", ep.CtrlPort) + " · IPv6 " + listenScope(dir+"/net/tcp6", ep.CtrlPort) + "。监听范围不代表公网可达。")
	}
	if ep.CtrlWildcard {
		c.warn("管理 API 绑定了通配地址，请核对防火墙是否仅允许可信设备访问。")
	}
	if ep.MixedCls == "wildcard" {
		c.warn("代理监听绑定了通配地址（" + ep.MixedBindCfg + "），建议绑定本机或显式可信 LAN IP。")
	}
	if len(ep.Secret) < 16 {
		c.warn("控制面板 secret 未设置或长度不足 16 位，请配置强随机密钥！仅指内核管理 API，更新时同步面板与本机调用方。")
	} else {
		c.log("[管理口] 密钥长度达标，未评估随机性。")
	}
	return strings.Join(strs, "|"), ep.CtrlPort
}

// doctorDNS: resolver lines and the fake-ip mode of the live config.
func doctorDNS(c *cli, live string) {
	c.log("[DNS / Fake-IP] 检查本地解析与配置状态：")
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, l := range textLines(string(b)) {
			if strings.HasPrefix(strings.TrimLeft(l, " \t\r\n\v\f"), "nameserver") {
				c.stdout("  " + l + "\n")
			}
		}
	}
	if !regularFile(live) {
		c.log("  未找到所选配置。")
		return
	}
	if b, err := os.ReadFile(live); err == nil && strings.Contains(string(b), "enhanced-mode: fake-ip") {
		c.log("  所选配置已启用 Fake-IP 模式。")
	}
}

// doctorNodes: core process and the self node counts of the intent.
func doctorNodes(ctx context.Context, c *cli, _ platform.CLIEnv) {
	if _, ok := toolRun(ctx, "pgrep", "-fa", "clash_meta|mihomo|/etc/openclash/clash"); ok {
		c.log("[内核与节点] 代理内核运行中。")
	} else {
		c.log("[内核与节点] 未检测到运行中的代理内核进程。")
	}
	md := compiler.DetectMode(platform.EtcDir())
	if !md.V4() {
		c.log("[自建节点] 本路由器尚未由 HomeNet 管理（" + md.Kind + "）。")
		return
	}
	direct, relay := 0, 0
	nodes, _ := md.Intent.Doc["self_nodes"].([]any)
	for _, n := range nodes {
		if m, _ := n.(map[string]any); m["mode"] == "relay" {
			relay++
		} else {
			direct++
		}
	}
	c.log("[自建节点] Direct=" + strconv.Itoa(direct) + ", Relay=" + strconv.Itoa(relay))
}

// doctorRules ports step 5b (find -maxdepth 1 -name '*.mrs' -size +0c).
func doctorRules(c *cli, env platform.CLIEnv) {
	if st, err := os.Stat(env.RuleDir); err != nil || !st.IsDir() {
		c.log("[规则集] 目录尚未初始化: " + env.RuleDir)
		return
	}
	n := 0
	if ents, err := os.ReadDir(env.RuleDir); err == nil {
		for _, e := range ents {
			if ok, _ := filepath.Match("*.mrs", e.Name()); !ok {
				continue
			}
			if info, err := e.Info(); err == nil && info.Size() > 0 {
				n++
			}
		}
	}
	c.log("[规则集] " + env.RuleDir + " 非空 .mrs 规则集: " + strconv.Itoa(n))
}

func regularFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}
