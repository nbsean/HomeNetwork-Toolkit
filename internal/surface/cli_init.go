package surface

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// cmdInit ports cmd_init (homenet:226-270): `init [--non-interactive]`.
// merge-init runs natively (policy.MergeInit), so the bash "no python3"
// fallback branches never apply. The engine tx lock is taken exactly like
// acquire_tx_lock (flock(2), no external flock binary).
func cmdInit(c *cli, _ []string) int {
	env := platform.LoadCLIEnv()
	c.log("=== [init] 初始化隔离目录与 secrets.yaml ===")
	if c.flags.dryRun {
		c.log("[dry-run] 计划创建目录: " + env.SecDir + " (700), " + env.RuleDir + ", " + env.ConfigDir + ", " + env.BackupDir + " (700)")
		c.log("[dry-run] 计划维护软链: " + filepath.Join(env.RuleDir, "high_risk_custom.yaml") + " -> " + env.HighRiskFile)
		r := policy.MergeInit(env.SecretsTpl, env.SecretsFile, true)
		engineResult(c, r)
		return r.Code
	}
	e := c.newEngine()
	defer e.Close()
	if !e.AcquireLock() {
		return 1
	}
	if code := initDirs(c, env); code != 0 {
		return code
	}
	r := policy.MergeInit(env.SecretsTpl, env.SecretsFile, false)
	engineResult(c, r)
	if r.Code != 0 {
		c.err("初始化或增量补全 " + env.SecretsFile + " 失败")
		return 1
	}
	if err := os.Chmod(env.SecretsFile, 0o600); err != nil {
		return 1 // bash: chmod fails under set -e
	}
	if !c.flags.nonInteractive && stdinIsTTY() {
		c.prompt("是否立即交互式安全录入核心密钥？[y/N]: ")
		ans, _ := c.stdin.readLine()
		if ans == "y" || ans == "Y" {
			if code := fillSecrets(c, env.SecretsFile); code != 0 {
				return code
			}
		}
	}
	if regularFile(env.HighRiskFile) {
		if err := linkHighRiskRule(env.HighRiskFile, filepath.Join(env.RuleDir, "high_risk_custom.yaml")); err != nil {
			c.err("无法维护高风险规则软链: " + err.Error())
			return 1
		}
	}
	c.log("初始化完成。本地凭据文件: " + env.SecretsFile + "（目录 700 / 文件 600）")
	return 0
}

// initDirs is `mkdir -p SEC RULE CONFIG BACKUP; chmod 700 SEC BACKUP`.
func initDirs(c *cli, env platform.CLIEnv) int {
	for _, d := range []string{env.SecDir, env.RuleDir, env.ConfigDir, env.BackupDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			c.err("无法创建目录: " + d)
			return 1
		}
	}
	for _, d := range []string{env.SecDir, env.BackupDir} {
		if err := os.Chmod(d, 0o700); err != nil {
			c.err("无法设置目录权限: " + d)
			return 1
		}
	}
	return 0
}

// linkHighRiskRule ports link_high_risk_rule (homenet:212-221): a relative
// symlink (os.path.relpath of the absolute paths), replaced atomically like
// `ln -sfn`.
func linkHighRiskRule(target, link string) error {
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		return err
	}
	absT, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	absL, err := filepath.Abs(link)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(filepath.Dir(absL), absT)
	if err != nil {
		return err
	}
	tmp := link + ".tmp-link." + randSuffix()
	if err := os.Symlink(filepath.ToSlash(rel), tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, link); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func randSuffix() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// secretPrompts are the three `read -rsp` prompts of interactive_fill_secrets.
var secretPrompts = [3]string{
	"  controller_secret（控制面板密钥）: ",
	"  subscriptions.primary（主上游订阅 URL）: ",
	"  gist.token（GitHub Fine-grained PAT）: ",
}

const echoSkipWarn = "无法关闭终端回显（stty 不可用或执行失败），为防止密钥明文回显，已跳过交互式密钥录入"

// fillSecrets ports interactive_fill_secrets (homenet:160-210). Secrets are
// read with terminal echo off (stty, ruling on S3-3 init), echo is restored
// right after each one, on error and on INT/TERM (cli.onSignal). If echo
// cannot be disabled the entry is skipped (fail-closed, WARN, nothing read,
// nothing written). Values stay in-process: never in argv, logs or children.
// A read error (EOF) exits 1 like bash `read` under set -e.
func fillSecrets(c *cli, f string) int {
	if !stdinIsTTY() {
		return 0
	}
	c.log("进入交互式安全录入（直接回车跳过并保留当前值，密钥输入不回显）：")
	var vals [4]string
	for i, p := range secretPrompts {
		v, ok, echoErr := readSecret(c, p)
		if echoErr {
			c.warn(echoSkipWarn)
			return 0
		}
		if !ok {
			return 1
		}
		c.stdout("\n")
		vals[i] = v
	}
	c.prompt("  gist.raw_url（Secret Gist / 私库 Raw URL）: ")
	url, ok := c.stdin.readLine()
	if !ok {
		return 1
	}
	vals[3] = url
	if vals == [4]string{} {
		c.log("未输入新值，保持 " + f + " 原样。")
		return 0
	}
	if err := writeFilledSecrets(f, vals); err != nil {
		c.err("写入录入字段失败: " + f)
		return 1
	}
	c.log("已安全写入录入字段至 " + f + "（chmod 600）。其余字段（如 vps_nodes / personal_domains）可直接编辑该文件补全。")
	return 0
}

// readSecret is one `read -rsp`: echo off, prompt, read, echo restored
// (deferred, so it also runs when the read fails).
func readSecret(c *cli, prompt string) (val string, ok, echoErr bool) {
	c.echoDisabling(true)
	if setTTYEcho(false) != nil {
		c.echoDisabling(false)
		return "", false, true
	}
	defer c.restoreEcho()
	c.prompt(prompt)
	val, ok = c.stdin.readLine()
	return val, ok, false
}

var (
	ctrlRe   = regexp.MustCompile(`(?m)^(controller_secret:\s*).*$`)
	subRe    = regexp.MustCompile(`(?m)^(\s+primary:\s*).*$`)
	tokRe    = regexp.MustCompile(`(?m)^(\s+token:\s*).*$`)
	rawURLRe = regexp.MustCompile(`(?m)^(\s+raw_url:\s*).*$`)
)

// writeFilledSecrets ports the python heredoc: universal-newline read,
// re.sub with group 1 + "\"<value>\"" (count=1 for the first three, all
// raw_url lines), atomic 0600 replace.
func writeFilledSecrets(path string, v [4]string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	txt := strings.ReplaceAll(strings.ReplaceAll(string(b), "\r\n", "\n"), "\r", "\n")
	for i, re := range []*regexp.Regexp{ctrlRe, subRe, tokRe, rawURLRe} {
		if v[i] != "" {
			txt = subQuoted(re, txt, v[i], i < 3)
		}
	}
	return platform.WriteFileAtomic(path, []byte(txt), 0o600)
}

// subQuoted replaces matches with group1 + `"` + val + `"` (val literal).
func subQuoted(re *regexp.Regexp, txt, val string, once bool) string {
	n := -1
	if once {
		n = 1
	}
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(txt, n) {
		b.WriteString(txt[last:m[0]])
		b.WriteString(txt[m[2]:m[3]] + `"` + val + `"`)
		last = m[1]
	}
	b.WriteString(txt[last:])
	return b.String()
}
