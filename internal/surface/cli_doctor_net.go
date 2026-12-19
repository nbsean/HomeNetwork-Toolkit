package surface

import (
	"bufio"
	"context"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// v2.0.0: the former `homenet diag` and `homenet audit` checks, folded into
// doctor as the [网络] and [安全] sections. All read-only; the TCP 443 check
// is skipped with --offline.

// doctorProcRoot / doctorSysNet / doctorSSHD are test seams (production: the
// fixed OpenWrt paths).
var (
	doctorProcRoute = "/proc/net/route"
	doctorSysNet    = "/sys/class/net"
	doctorSSHD      = "/etc/ssh/sshd_config"
	doctorCertDir   = "/etc/ssl/homenet"
	doctorTCPHosts  = []string{"www.baidu.com", "github.com"}
)

// doctorNetwork: default route + interface MTUs (procfs / sysfs, no ip
// binary needed) and, unless offline, a TCP 443 connect to two public
// hosts through curl (connect only, no request body).
func doctorNetwork(ctx context.Context, c *cli, offline bool) {
	c.log("[网络] 默认路由与接口 MTU：")
	if gw, dev, ok := defaultRoute(doctorProcRoute); ok {
		c.stdout("  default via " + gw + " dev " + dev + "\n")
	} else {
		c.stdout("  未找到默认路由\n")
	}
	for _, l := range interfaceMTUs(doctorSysNet, 8) {
		c.stdout("  " + l + "\n")
	}
	if offline {
		c.log("[网络] 已启用 --offline，跳过外网 TCP 443 连通性检测。")
		return
	}
	if !platform.CommandExists("curl") {
		c.warn("[网络] 未找到 curl，跳过 TCP 443 连通性检测")
		return
	}
	c.log("[网络] 公共 HTTPS 443 TCP 连通性：")
	for _, h := range doctorTCPHosts {
		out, ok := toolRun(ctx, "curl", "-q", "-s", "-o", "/dev/null", "--noproxy", "*", "--connect-timeout", "4", "--max-time", "6",
			"-w", "%{time_connect}", "https://"+h+"/")
		ms := ""
		if f, err := strconv.ParseFloat(strings.TrimSpace(out), 64); err == nil && f > 0 {
			ms = strconv.Itoa(int(f*1000)) + " ms"
		}
		if ms != "" {
			c.stdout("  [PASS] " + h + ":443 TCP 连接成功 (" + ms + ")\n")
		} else if ok {
			c.stdout("  [PASS] " + h + ":443 TCP 连接成功\n")
		} else {
			c.warn("  [WARN] " + h + ":443 TCP 连接失败")
		}
	}
}

// defaultRoute reads the IPv4 default route from /proc/net/route.
func defaultRoute(path string) (gw, dev string, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 3 || fs[1] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(fs[2])
		if err != nil || len(b) != 4 {
			continue
		}
		return netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}).String(), fs[0], true
	}
	return "", "", false
}

// interfaceMTUs lists "<iface> mtu <n>" for up to max interfaces (lo skipped).
func interfaceMTUs(dir string, max int) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		if e.Name() != "lo" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		if len(out) == max {
			break
		}
		b, err := os.ReadFile(filepath.Join(dir, n, "mtu"))
		if err != nil {
			continue
		}
		out = append(out, n+" mtu "+strings.TrimSpace(string(b)))
	}
	return out
}

// doctorSecurity: the credential store and TLS key permissions and the
// sshd password login switch. Returns the number of findings.
func doctorSecurity(c *cli) int {
	c.log("[安全] 只读基线检查：")
	issues := 0
	etc := platform.EtcDir()
	if st, err := os.Stat(etc); err == nil && st.IsDir() {
		if m := st.Mode().Perm(); m != 0o700 {
			c.warn("  " + etc + " 权限为 " + strconv.FormatUint(uint64(m), 8) + "（要求 700）")
			issues++
		} else {
			c.stdout("  [PASS] " + etc + " 权限为 700\n")
		}
		ents, _ := os.ReadDir(etc)
		for _, e := range ents {
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			if m := info.Mode().Perm(); m&0o077 != 0 {
				c.warn("  文件权限过宽: " + filepath.Join(etc, e.Name()) + " (" + strconv.FormatUint(uint64(m), 8) + "，要求 600)")
				issues++
			}
		}
	} else {
		c.stdout("  [INFO] 未检测到 " + etc + "（尚未由 HomeNet 管理）\n")
	}
	_ = filepath.WalkDir(doctorCertDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.Contains(d.Name(), "key") || !strings.HasSuffix(d.Name(), ".pem") {
			return nil
		}
		if info, e := d.Info(); e == nil && info.Mode().Perm()&0o077 != 0 {
			c.warn("  TLS 私钥权限过宽: " + p + " (" + strconv.FormatUint(uint64(info.Mode().Perm()), 8) + ")")
			issues++
		}
		return nil
	})
	if b, err := os.ReadFile(doctorSSHD); err == nil {
		yes := false
		for _, l := range textLines(string(b)) {
			f := strings.Fields(l)
			if len(f) >= 2 && strings.EqualFold(f[0], "PasswordAuthentication") && strings.EqualFold(f[1], "yes") {
				yes = true
			}
		}
		if yes {
			c.warn("  SSH 允许密码登录（PasswordAuthentication yes），建议改用密钥登录")
			issues++
		} else {
			c.stdout("  [PASS] SSH 未显式开启密码登录\n")
		}
	}
	c.log("[安全] 发现 " + strconv.Itoa(issues) + " 项安全告警（仅文件权限和 SSH，监听与防火墙见上文）。")
	return issues
}
