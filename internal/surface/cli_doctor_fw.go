package surface

import (
	"context"
	"regexp"
	"strconv"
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
		// Match policy lines within three rows of a relevant input chain.
		chains := regexp.MustCompile("chain (input_wan|zone_wan_input|input)")
		policy := regexp.MustCompile("policy (accept|drop|reject)")
		until, remaining := -1, 3
		for i, l := range lines {
			if chains.MatchString(l) {
				until = i + 3
			}
			if i <= until && policy.MatchString(l) {
				c.stdout("  [policy] " + l + "\n")
				remaining--
				if remaining == 0 {
					break
				}
			}
		}
		firewallEvidence(c, "nftables", lines, ports, true)
	case platform.CommandExists("iptables") || platform.CommandExists("ip6tables"):
		c.log("[防火墙] 检测到 fw3 / iptables，执行深度只读 WAN 侧端口 (" + ports + ") 检测：")
		for _, tool := range []string{"iptables", "ip6tables"} {
			if !platform.CommandExists(tool) {
				c.log("[防火墙] " + tool + " 不可用，该协议族未核实。")
				continue
			}
			rs, ok := captureTool(ctx, tool, "-S")
			if !ok {
				c.warn("  [UNKNOWN] 无法读取 " + tool + " 规则集（可能权限不足），请使用 root 核实 WAN 侧端口隔离！")
				continue
			}
			lines := textLines(rs)
			for _, l := range lines {
				if strings.HasPrefix(l, "-P INPUT ") || strings.HasPrefix(l, "-P zone_wan_input ") {
					c.stdout("  [policy] " + l + "\n")
				}
			}
			firewallEvidence(c, tool, lines, ports, false)
		}
	default:
		c.warn("[防火墙] [UNKNOWN] 未检测到 nft / iptables 命令，无法确认 WAN 侧端口 (" + ports + ") 暴露状态！")
	}
}

// captureTool is `out=$(tool ... 2>/dev/null)`: ok only for exit 0 and a
// non-empty result; trailing newlines are stripped like $(...).
func captureTool(ctx context.Context, name string, args ...string) (string, bool) {
	out, ok := toolRun(ctx, name, args...)
	out = strings.TrimRight(out, "\n")
	return out, ok && out != ""
}

func listenScope(path string, port int) string {
	scope, _ := socketTable(path, port, nil)
	return scope
}

// Chain names are evidence, not an evaluation of the entire firewall.
// Keep unmatched/custom chains uncertain. Never copy raw rules into reports.
func firewallEvidence(c *cli, tool string, lines []string, ports string, nft bool) {
	field := regexp.MustCompile(`\bdports?\s+(\{[0-9, \t:-]+\}|[0-9,:-]+)(?:\s|$)`)
	quoted := regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	accept := regexp.MustCompile(`(?:^|\s)accept(?:\s|$)`)
	wanted := strings.Split(ports, "|")
	chain := ""
	var wan, local, unknown int
	for _, line := range lines {
		line = strings.TrimSpace(quoted.ReplaceAllString(line, ""))
		if nft {
			if strings.HasPrefix(line, "chain ") {
				chain, _, _ = strings.Cut(strings.TrimPrefix(line, "chain "), " ")
				continue
			}
			if line == "}" {
				chain = ""
				continue
			}
			line, _, _ = strings.Cut(line, " comment ")
			if !accept.MatchString(line) {
				continue
			}
		} else {
			if !strings.HasPrefix(line, "-A ") || !strings.Contains(line+" ", " -j ACCEPT ") {
				continue
			}
			chain, _, _ = strings.Cut(line[3:], " ")
		}
		if strings.Contains(line, "! --dport") {
			continue
		}
		match := field.FindStringSubmatch(line)
		if len(match) == 0 {
			continue
		}
		hit := false
		for _, part := range strings.Split(strings.Trim(match[1], "{}"), ",") {
			lo, hi, span := strings.Cut(strings.ReplaceAll(strings.TrimSpace(part), ":", "-"), "-")
			l, e := strconv.Atoi(lo)
			if !span {
				hi = lo
			}
			r, err := strconv.Atoi(hi)
			if e != nil || err != nil || l < 1 || r > 65535 {
				continue
			}
			for _, w := range wanted {
				if p, err := strconv.Atoi(w); err == nil && l <= p && p <= r {
					hit = true
					break
				}
			}
			if hit {
				break
			}
		}
		if !hit {
			continue
		}
		switch strings.ToLower(chain) {
		case "input_wan", "zone_wan_input", "input_wan6", "zone_wan6_input":
			wan++
		case "input_lan", "zone_lan_input":
			local++
		default:
			unknown++
		}
	}
	if wan+local+unknown == 0 {
		c.log("  [防火墙] " + tool + " 未匹配到显式放行规则，不能据此确认 WAN 隔离。")
		return
	}
	c.warn("  [WARN] 发现放行敏感端口 (" + ports + ") 的 " + tool + " 规则。WAN 链 " + strconv.Itoa(wan) + "，LAN 链 " + strconv.Itoa(local) + "，其他 " + strconv.Itoa(unknown) + "。")
	if wan > 0 {
		c.warn("  WAN 输入链存在放行规则，请优先核对来源限制与前序规则。")
	} else {
		c.log("  未见明确 WAN 链放行，仍需核对默认策略及自定义链。")
	}
}
