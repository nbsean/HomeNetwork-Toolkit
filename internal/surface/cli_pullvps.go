package surface

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// pullArgs is the parsed `pull-vps` argument list (homenet:3071-3095).
type pullArgs struct {
	target, node, port, key string
	apply                   bool
}

const pullUsage = "用法: ./homenet pull-vps <user@host> --node <节点键名> [-p <ssh端口>] [-i <私钥路径>] [--apply]"

// parsePullArgs ports the bash while/case loop; msg != "" is the err text.
func parsePullArgs(args []string, defKey string) (pullArgs, string) {
	p := pullArgs{key: defKey}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--node" || a == "-p" || a == "--port" || a == "-i" || a == "--identity":
			if i+1 >= len(args) {
				return p, map[string]string{"--node": "pull-vps: --node 需要指定节点名称", "-p": "pull-vps: -p 需要指定 SSH 端口",
					"--port": "pull-vps: -p 需要指定 SSH 端口", "-i": "pull-vps: -i 需要指定私钥路径", "--identity": "pull-vps: -i 需要指定私钥路径"}[a]
			}
			i++
			switch a {
			case "--node":
				p.node = args[i]
			case "-p", "--port":
				p.port = args[i]
			default:
				p.key = args[i]
			}
		case a == "--apply":
			p.apply = true
		case strings.HasPrefix(a, "-"):
			return p, "pull-vps 未知选项: " + a
		case p.target == "":
			p.target = a
		default:
			return p, "pull-vps 多余位置参数: " + a
		}
	}
	return p, ""
}

var sshPortRe = regexp.MustCompile(`^[0-9]{1,5}$`)

// cmdPullVPS ports cmd_pull_vps (homenet:3067-3159). ssh/dbclient is a
// platform tool exec'd without a shell (SSH_BIN seam); the key path is the
// only credential-bearing argument, exactly as in bash. The pulled JSON goes
// to update-vps-node in-process (never argv, never logs: the engine prints
// only redacted fields). With --apply the same engine (lock already held)
// runs sync -> apply -> doctor like the bash chain under one fd-9 lock.
func cmdPullVPS(c *cli, args []string) int {
	env := platform.LoadCLIEnv()
	c.log("=== [pull-vps] 受限 SSH 拉取 VPS 参数 -> 强校验 -> 原子回填 secrets.yaml ===")
	p, msg := parsePullArgs(args, env.VPSPullKey)
	if msg == "" {
		msg = pullPrecheck(p, env)
	}
	if msg != "" {
		c.err(msg)
		return 1
	}
	if !regularFile(p.key) {
		pullMissingKey(c, env.SecDir, p.key)
		return 1
	}
	warnPerm600(c, p.key)
	sshPath := platform.LookPath(env.SSHBin)
	if sshPath == "" {
		c.err("未找到 SSH 客户端: " + env.SSHBin)
		return 1
	}
	ctx := context.Background()
	e := c.newEngine()
	defer e.Close()
	if !c.flags.dryRun && !e.AcquireLock() {
		return 1
	}
	c.log("正在从 " + p.target + " 拉取 /etc/sing-box/client-params.json（节点: " + p.node + "）...")
	argv := append(sshArgs(ctx, env.SSHBin, sshPath, p), p.target, "cat /etc/sing-box/client-params.json")
	out, errb, code, rerr := platform.RunStdinInherit(ctx, env.SSHBin, argv)
	if len(errb) > 0 {
		c.stderr(string(errb))
	}
	if rerr != nil || code != 0 {
		c.err("SSH 拉取失败（目标: " + p.target + "），已中止更新且未修改 " + env.SecretsFile)
		return 1
	}
	r := policy.UpdateVPSNode(bytes.NewReader(bytes.TrimRight(out, "\n")), env.SecretsFile, p.node, c.flags.dryRun)
	engineResult(c, r)
	if r.Code != 0 {
		c.err("VPS 参数校验或回填失败，已保留原 " + env.SecretsFile)
		return 1
	}
	if c.flags.dryRun {
		return 0
	}
	if err := os.Chmod(env.SecretsFile, 0o600); err != nil {
		return 1
	}
	if !p.apply {
		return 0
	}
	c.log("检测到 --apply，自动联动执行 sync -> apply -> doctor...")
	if code := e.Sync(ctx); code != 0 {
		return code
	}
	if code := e.Apply(ctx); code != 0 {
		return code
	}
	return cmdDoctor(c, nil)
}

// pullPrecheck ports homenet:3097-3102.
func pullPrecheck(p pullArgs, env platform.CLIEnv) string {
	switch {
	case p.target == "":
		return pullUsage
	case p.node == "":
		return "pull-vps 必须通过 --node 指定要更新的 vps_nodes 节点名称"
	case p.port != "" && !validSSHPort(p.port):
		return "pull-vps SSH 端口非法: " + p.port
	case !regularFile(env.SecretsFile):
		return "未找到 " + env.SecretsFile + "，请先从 openclash/secrets.example.yaml 初始化（或运行 ./homenet init）"
	}
	return ""
}

func validSSHPort(s string) bool {
	if !sshPortRe.MatchString(s) {
		return false
	}
	n, _ := strconv.Atoi(s) // 10#$port: leading zeros are decimal
	return n >= 1 && n <= 65535
}

func pullMissingKey(c *cli, secDir, key string) {
	c.warn("未找到拉取专用私钥: " + key)
	c.warn("请在路由器上使用 dropbearkey 生成专用私钥并部署公钥至 VPS authorized_keys：")
	c.warn("  mkdir -p " + secDir + " && chmod 700 " + secDir)
	c.warn("  dropbearkey -t ed25519 -f " + key)
	c.warn("  chmod 600 " + key)
}

// warnPerm600 ports check_perm_600 (stat -c %a; special bits included).
func warnPerm600(c *cli, f string) {
	st, err := os.Stat(f)
	if err != nil {
		return
	}
	mode := octalMode(st.Mode())
	if mode != "600" && mode != "400" {
		c.warn("文件权限过宽（当前 " + mode + "）：" + f + "，建议执行 chmod 600 \"" + f + "\"")
	}
}

// sshArgs ports the dropbear detection and argument build (3117-3132).
func sshArgs(ctx context.Context, sshBin, sshPath string, p pullArgs) []string {
	var a []string
	if isDropbear(ctx, sshBin, sshPath) {
		a = []string{"-y", "-i", p.key}
	} else {
		a = []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new", "-i", p.key}
	}
	if p.port != "" {
		a = append(a, "-p", p.port)
	}
	return a
}

func isDropbear(ctx context.Context, sshBin, sshPath string) bool {
	if filepath.Base(sshBin) == "dbclient" {
		return true
	}
	if abs, err := filepath.Abs(sshPath); err == nil {
		if real, err := filepath.EvalSymlinks(abs); err == nil && strings.Contains(real, "dropbear") {
			return true
		}
	}
	out, errb, _, _ := platform.ExecRunner{}.Run(ctx, sshBin, []string{"-V"}, nil)
	return strings.Contains(strings.ToLower(string(out)+string(errb)), "dropbear")
}
