package surface

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// cmdDoctor ports cmd_doctor (homenet:2764-2884): a read-only health check.
// Platform tools (dmesg, nft, iptables, pgrep) run shell-free; the bash
// awk/grep/sed/find/python glue is native. Always exit 0. doctor --env`n// is the separate environment check (cli_doctor_env.go).
func cmdDoctor(c *cli, args []string) int {
	if len(args) > 0 && args[0] == "--env" {
		return envRefresh(c, true)
	}
	env := platform.LoadCLIEnv()
	ctx := context.Background()
	c.log("=== [doctor] 一键只读体检（低内存路由 / 端口与防火墙 / DNS / 节点 / 规则集）===")
	doctorMemory(c, env)
	doctorOOM(ctx, c)
	ports := doctorListen(c, env)
	doctorFirewall(ctx, c, ports)
	doctorDNS(c, env)
	doctorNodes(ctx, c, env)
	doctorRules(c, env)
	if st, err := os.Stat(env.SecDir); err == nil && st.IsDir() {
		c.log("[隔离权限] " + env.SecDir + " 权限: " + statModeA(env.SecDir) + "（推荐 700）")
	}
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

// grepCount is `grep -c <fixed>`; "" when the file is unreadable.
func grepCount(path, fixed string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	n := 0
	for _, l := range textLines(string(b)) {
		if strings.Contains(l, fixed) {
			n++
		}
	}
	return strconv.Itoa(n)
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

var oomRe = regexp.MustCompile(`(?i)out of memory|oom-killer|killed process`)

// doctorOOM ports step 1b (dmesg | grep -ciE ...).
func doctorOOM(ctx context.Context, c *cli) {
	if !platform.CommandExists("dmesg") {
		return
	}
	out, _ := toolRun(ctx, "dmesg")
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

// doctorListen ports step 2 (homenet:2791-2830): inspect-ports natively,
// returning the port alternation used by the firewall check.
func doctorListen(c *cli, env platform.CLIEnv) string {
	ports := "9090|7890|7892|7895|7874"
	if !regularFile(env.TargetCfg) {
		return ports
	}
	info := policy.InspectPorts(env.TargetCfg)
	set := map[int]bool{9090: true, 7890: true, 7892: true, 7895: true}
	for _, p := range info.Ports {
		set[p] = true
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
	ports = strings.Join(strs, "|")
	// bash `read -r` trims IFS whitespace around each value.
	ec, px, dns := strings.Trim(info.ExternalController, " \t"), strings.Trim(info.BindAddress, " \t"), strings.Trim(info.DNSListen, " \t")
	c.log("[监听边界] external-controller=" + orUnset(ec) + " | bind-address=" + orUnset(px) + " | dns.listen=" + orUnset(dns))
	if strings.HasPrefix(ec, "0.0.0.0") || strings.HasPrefix(ec, "*") || strings.HasPrefix(ec, "[::]") {
		c.warn("管理 API 绑定了通配地址（" + ec + "），存在暴露风险！请改绑 127.0.0.1 或显式可信 LAN IP。")
	}
	if px == "0.0.0.0" || px == "*" {
		c.warn("代理监听绑定了通配地址（" + px + "），建议绑定本机或显式可信 LAN IP。")
	}
	if !info.SecretSet || info.SecretLen < 16 {
		c.warn("控制面板 secret 未设置或长度不足 16 位，请配置强随机密钥！")
	}
	return ports
}

// statModeA is `stat -c '%a'` (lstat) or "unknown".
func statModeA(p string) string {
	st, err := os.Lstat(p)
	if err != nil {
		return "unknown"
	}
	return octalMode(st.Mode())
}

// octalMode is the `%a` rendering: permission bits plus setuid/setgid/sticky.
func octalMode(m os.FileMode) string {
	v := uint64(m.Perm())
	if m&os.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		v |= 0o1000
	}
	return strconv.FormatUint(v, 8)
}

var nameserverRe = regexp.MustCompile(`^[[:space:]]*nameserver`)

// doctorDNS ports step 4 (homenet:2836-2846).
func doctorDNS(c *cli, env platform.CLIEnv) {
	c.log("[DNS / Fake-IP] 检查本地解析与配置状态：")
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, l := range textLines(string(b)) {
			if nameserverRe.MatchString(l) {
				c.stdout("  " + l + "\n")
			}
		}
	}
	if !regularFile(env.TargetCfg) {
		c.log("  目标配置尚未渲染（" + env.TargetCfg + "）。")
		return
	}
	if b, err := os.ReadFile(env.TargetCfg); err == nil && strings.Contains(string(b), "enhanced-mode: fake-ip") {
		c.log("  目标配置已启用 Fake-IP 模式。")
	}
}

// doctorNodes ports step 5a (pgrep + landing node counts).
func doctorNodes(ctx context.Context, c *cli, env platform.CLIEnv) {
	if _, ok := toolRun(ctx, "pgrep", "-fa", "clash_meta|mihomo|/etc/openclash/clash"); ok {
		c.log("[内核与节点] clash_meta/mihomo 运行中。")
	} else {
		c.log("[内核与节点] 未检测到运行中的 clash_meta/mihomo 进程。")
	}
	if !regularFile(env.LandingFile) {
		c.log("[双模节点] 尚未生成 " + env.LandingFile + "。")
		return
	}
	lf := env.LandingFile
	c.log("[双模节点] Direct=" + grepCount(lf, "Self-Direct-") + ", Relay=" + grepCount(lf, "Self-Relay-") +
		", x25519mlkem768=" + grepCount(lf, "support-x25519mlkem768: true") + "（来源: " + lf + "）")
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
	c.log("[规则集] " + env.RuleDir + " 已加载非空 .mrs 规则集: " + strconv.Itoa(n) + " / 20")
	link := filepath.Join(env.RuleDir, "high_risk_custom.yaml")
	lst, lerr := os.Lstat(link)
	st, serr := os.Stat(link)
	if lerr == nil && lst.Mode()&os.ModeSymlink != 0 && serr == nil && st.Size() > 0 {
		c.log("[规则集] high_risk_custom.yaml 软链正常且非空。")
	} else {
		c.log("[规则集] high_risk_custom.yaml 尚未就绪或为空。")
	}
}
