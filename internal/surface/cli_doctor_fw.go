package surface

import (
	"context"
	"regexp"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// doctorFirewall ports check_firewall_wan_ports (homenet:2723-2762): nft
// (fw4) first, then iptables (fw3); both run shell-free, the grep/sed/head
// pipelines are native.
func doctorFirewall(ctx context.Context, c *cli, ports string) {
	switch {
	case platform.CommandExists("nft"):
		c.log("[防火墙] 检测到 fw4 / nftables，执行深度只读 WAN 侧端口 (" + ports + ") 检测：")
		rs, ok := captureTool(ctx, "nft", "list", "ruleset")
		if !ok {
			c.warn("  [UNKNOWN] 无法读取 nftables 规则集（可能权限不足或规则未加载），请使用 root 核实 WAN 侧端口隔离！")
			return
		}
		lines := textLines(rs)
		pol := headN(grepLines(withAfterContext(lines, nftChainRe, 3), nftPolicyRe), 3)
		printPrefixed(c, pol, "  [policy] ")
		hits := headN(grepLines(grepLines(lines, regexp.MustCompile("dport.*("+ports+")")), acceptIRe), 10)
		if len(hits) > 0 {
			c.warn("  [WARN] 发现放行敏感端口 (" + ports + ") 的 nft 规则，请核实仅限 LAN/本机而非 WAN 公网：")
			printPrefixed(c, hits, "    ")
			return
		}
		c.log("  [PASS] 已深度检查 nftables，未发现面向 WAN 放行 (" + ports + ") 的规则。")
	case platform.CommandExists("iptables"):
		c.log("[防火墙] 检测到 fw3 / iptables，执行深度只读 WAN 侧端口 (" + ports + ") 检测：")
		rs, ok := captureTool(ctx, "iptables", "-S")
		if !ok {
			c.warn("  [UNKNOWN] 无法读取 iptables 规则集（可能权限不足），请使用 root 核实 WAN 侧端口隔离！")
			return
		}
		lines := textLines(rs)
		printPrefixed(c, grepLines(lines, iptPolicyRe), "  [policy] ")
		hits := headN(grepLines(grepLines(lines, regexp.MustCompile(`dport (`+ports+`)\b`)), iptAcceptRe), 10)
		if len(hits) > 0 {
			c.warn("  [WARN] 发现放行敏感端口 (" + ports + ") 的 iptables 规则，请核实未对 WAN 放行：")
			printPrefixed(c, hits, "    ")
			return
		}
		c.log("  [PASS] 已深度检查 iptables，未发现面向 WAN 放行 (" + ports + ") 的规则。")
	default:
		c.warn("[防火墙] [UNKNOWN] 未检测到 nft / iptables 命令，无法确认 WAN 侧端口 (" + ports + ") 暴露状态！")
	}
}

var (
	nftChainRe  = regexp.MustCompile(`chain (input_wan|zone_wan_input|input)`)
	nftPolicyRe = regexp.MustCompile(`policy (accept|drop|reject)`)
	acceptIRe   = regexp.MustCompile(`(?i)accept`)
	iptPolicyRe = regexp.MustCompile(`^-P (INPUT|zone_wan_input) `)
	iptAcceptRe = regexp.MustCompile(` -j ACCEPT`)
)

// captureTool is `out=$(tool ... 2>/dev/null)`: ok only for exit 0 and a
// non-empty result; trailing newlines are stripped like $(...).
func captureTool(ctx context.Context, name string, args ...string) (string, bool) {
	out, ok := toolRun(ctx, name, args...)
	out = strings.TrimRight(out, "\n")
	return out, ok && out != ""
}

func grepLines(lines []string, re *regexp.Regexp) []string {
	var out []string
	for _, l := range lines {
		if re.MatchString(l) {
			out = append(out, l)
		}
	}
	return out
}

// withAfterContext is `grep -E re -A n` without the "--" group separators
// (they never match the follow-up policy filter).
func withAfterContext(lines []string, re *regexp.Regexp, n int) []string {
	var out []string
	until := -1
	for i, l := range lines {
		if re.MatchString(l) {
			until = i + n
		}
		if i <= until {
			out = append(out, l)
		}
	}
	return out
}

func headN(lines []string, n int) []string {
	if len(lines) > n {
		return lines[:n]
	}
	return lines
}

// printPrefixed is `printf '%s\n' "$x" | sed 's/^/<p>/'` for a non-empty x.
func printPrefixed(c *cli, lines []string, p string) {
	for _, l := range lines {
		c.stdout(p + l + "\n")
	}
}
