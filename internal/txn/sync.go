package txn

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// Sync ports cmd_sync (homenet:298-407) 1:1: gist plan → (dry-run: checks
// only) → engine tx lock → isolated generation dir → multi-source fetch +
// merge → render → core precheck → staging-publish. It never touches the
// live files: everything goes to $STAGING_DIR/generations/<gen-id>/ and the
// staging pointer. The engine subcommands run natively (policy), not via
// `__engine` subprocesses. ok exit 0, any error exit 1 (bash `err`).
func (e *Engine) Sync(ctx context.Context) int {
	if md, ok, code := e.modeGate("sync"); !ok {
		return code
	} else if md.V4() {
		return e.syncV4(ctx, md)
	}
	e.Log("=== [sync] 统一互斥 -> 独立 generation 暂存渲染 -> 内核静态预检 -> 原子代际登记 ===")
	if !isFile(e.Env.SecretsFile) {
		return e.fail("未找到 " + e.Env.SecretsFile + "，请先执行: ./homenet init")
	}
	e.checkPerm600(e.Env.SecretsFile)
	// bash `plan=$(engine gist-plan …)` captures stdout (the plan lines) and
	// never prints it; only the child's stderr reaches the terminal.
	res, plan := policy.GistPlan(e.Env.SecretsFile)
	e.stderrRaw(res.ErrText)
	if res.Code != 0 {
		return e.fail("Gist/私库规则计划校验失败，已中止同步")
	}
	if e.DryRun {
		return e.syncDryRun(plan)
	}
	if !e.acquireLock() {
		return ExitErr
	}
	gen, code := e.syncNewGeneration()
	if code != 0 {
		return code
	}
	if code := e.syncRules(gen, plan); code != 0 {
		return code
	}
	return e.syncRenderPublish(ctx, gen)
}

// engineOut forwards an engine Result the way bash shows an `engine ...`
// child: stdout to stdout, stderr to stderr, unchanged.
func (e *Engine) engineOut(r policy.Result) {
	if r.OutText != "" && e.Out != nil {
		e.Out(r.OutText)
	}
	e.stderrRaw(r.ErrText)
}

// checkPerm600 ports check_perm_600 (homenet:123-130).
func (e *Engine) checkPerm600(f string) {
	st, err := os.Stat(f)
	if err != nil {
		return
	}
	mode := strconv.FormatUint(uint64(st.Mode().Perm()), 8)
	if mode != "600" && mode != "400" {
		e.Warn("文件权限过宽（当前 " + mode + "）：" + f + "，建议执行 chmod 600 \"" + f + "\"")
	}
}

func (e *Engine) stagingPath(name string) string { return filepath.Join(e.Env.StagingDir, name) }

// syncDryRun ports homenet:309-326: no lock, no directories, no writes.
func (e *Engine) syncDryRun(plan []policy.RuleSource) int {
	hr := e.stagingPath("high_risk_custom.yaml")
	if len(plan) > 0 {
		e.Log("[dry-run] 检测到 " + strconv.Itoa(len(plan)) + " 个通过白名单校验的 Gist/私库规则源，将执行多源合并 + 去重并写入隔离 generation 暂存")
	} else {
		e.Log("未配置远程 Gist/私库 URL，仅合并本地 high_risk_domains（若存在）...")
	}
	r := policy.MergeRules(e.Env.SecretsFile, hr, nil, true)
	e.engineOut(r)
	if r.Code != 0 {
		return e.fail("dry-run 规则校验失败")
	}
	r = policy.Render(e.Env.SecretsFile, e.Env.MainTpl, e.stagingPath("landing_nodes.yaml"), e.stagingPath(filepath.Base(e.Env.TargetCfg)), true)
	e.engineOut(r)
	if r.Code != 0 {
		return e.fail("dry-run 配置渲染校验失败")
	}
	if isExecutable(e.Env.CoreBin) {
		e.Log("[dry-run] 将调用内核静态预检暂存配置: " + e.Env.CoreBin + " -t -f <gen_cfg>")
	} else {
		e.Log("未检测到路由器内核 " + e.Env.CoreBin + "（非路由或未安装环境），已完成暂存产物引擎级占位符与结构校验。")
	}
	return ExitOK
}

// syncGen is one isolated staging generation.
type syncGen struct{ id, dir, cfg, landing, highRisk string }

// syncNewGeneration ports homenet:329-343 (dirs 0700, gen-<ts>-<pid>-<hex8>).
// New directories are 0700 like `mkdir -p` under the bash `umask 077`.
func (e *Engine) syncNewGeneration() (syncGen, int) {
	gens := e.stagingPath("generations")
	for _, d := range []string{e.Env.SecDir, e.Env.StagingDir, gens, e.Env.RuleDir, e.Env.ConfigDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return syncGen{}, e.fail("无法创建目录: " + d)
		}
	}
	for _, d := range []string{e.Env.SecDir, e.Env.StagingDir, gens} {
		if err := os.Chmod(d, 0o700); err != nil {
			return syncGen{}, e.fail("无法设置目录权限: " + d)
		}
	}
	var rb [4]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return syncGen{}, e.fail("生成 staging generation 随机标识失败")
	}
	id := "gen-" + time.Now().Format("20060102-150405") + "-" + strconv.Itoa(os.Getpid()) + "-" + hex.EncodeToString(rb[:])
	g := syncGen{id: id, dir: filepath.Join(gens, id)}
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return syncGen{}, e.fail("无法创建代际目录: " + g.dir)
	}
	_ = os.Chmod(g.dir, 0o700)
	g.cfg = filepath.Join(g.dir, filepath.Base(e.Env.TargetCfg))
	g.landing = filepath.Join(g.dir, filepath.Base(e.Env.LandingFile))
	g.highRisk = filepath.Join(g.dir, filepath.Base(e.Env.HighRiskFile))
	return g, ExitOK
}

// syncRules ports step 1 (homenet:345-381).
func (e *Engine) syncRules(g syncGen, plan []policy.RuleSource) int {
	if len(plan) == 0 {
		e.Log("未配置远程 Gist/私库 URL，仅合并本地 high_risk_domains（若存在）...")
		r := policy.MergeRules(e.Env.SecretsFile, g.highRisk, nil, false)
		e.engineOut(r)
		if r.Code != 0 {
			_ = os.RemoveAll(g.dir)
			return e.fail("本地规则校验/合并失败，已丢弃隔离代际 " + g.id)
		}
		return ExitOK
	}
	dl, failed := e.fetchSources(g, plan)
	if !failed && len(dl) > 0 {
		r := policy.MergeRules(e.Env.SecretsFile, g.highRisk, dl, false)
		e.engineOut(r)
		if r.Code != 0 {
			e.Warn("多源规则校验/合并未通过，已保留原有文件不破坏现网")
			failed = true
		}
	}
	for _, f := range dl {
		_ = os.Remove(f)
	}
	if failed && isFile(e.Env.HighRiskFile) && !isFile(g.highRisk) {
		if !copyAtomic(e.Env.HighRiskFile, g.highRisk) {
			return e.fail("无法复制现网高风险规则到隔离代际 " + g.id)
		}
	}
	return ExitOK
}

// fetchSources ports the safe-fetch loop: the first failing source stops
// the loop (bash `break`) and keeps the existing rule file.
func (e *Engine) fetchSources(g syncGen, plan []policy.RuleSource) ([]string, bool) {
	var dl []string
	pid := strconv.Itoa(os.Getpid())
	for i, src := range plan {
		idx := strconv.Itoa(i + 1)
		tmp := filepath.Join(g.dir, ".rule_"+idx+".dl."+pid+".yaml")
		e.Log("安全拉取规则源 #" + idx + " (" + src.Name + ")（白名单域名 + 禁跨域重定向 + PAT 零进程参数暴露）...")
		r := policy.SafeFetch(e.Env.SecretsFile, src.URL, tmp)
		e.engineOut(r)
		if r.Code != 0 {
			e.Warn("规则源 #" + idx + " (" + src.Name + ") 拉取失败，保留原有规则文件不破坏现网")
			_ = os.Remove(tmp)
			return dl, true
		}
		dl = append(dl, tmp)
	}
	return dl, false
}

// syncRenderPublish ports steps 2-4 (homenet:383-406).
func (e *Engine) syncRenderPublish(ctx context.Context, g syncGen) int {
	r := policy.Render(e.Env.SecretsFile, e.Env.MainTpl, g.landing, g.cfg, false)
	e.engineOut(r)
	if r.Code != 0 {
		_ = os.RemoveAll(g.dir)
		return e.fail("渲染配置失败，已丢弃隔离代际 " + g.id)
	}
	if isExecutable(e.Env.CoreBin) {
		e.Log("执行内核静态预检（隔离代际 " + g.id + "）: " + e.Env.CoreBin + " -t -f " + g.cfg)
		if !e.corePrecheck(ctx, g.cfg, g.landing, g.highRisk) {
			_ = os.RemoveAll(g.dir)
			return e.fail("内核静态预检未通过，已丢弃隔离代际 " + g.id + "（未覆盖可发布代际与现网文件）")
		}
		e.Log("内核静态预检通过！")
	} else {
		e.Log("未检测到路由器内核 " + e.Env.CoreBin + "（非路由或未安装环境），已完成代际产物引擎级占位符与结构校验。")
	}
	r = policy.StagingPublish(e.Env.StagingDir, g.id, e.Env.SecretsFile, e.Env.MainTpl, e.Env.TargetCfg,
		e.Env.LandingFile, e.Env.HighRiskFile, filepath.Join(e.Env.RuleDir, "high_risk_custom.yaml"))
	e.engineOut(r)
	if r.Code != 0 {
		_ = os.RemoveAll(g.dir)
		return e.fail("登记可发布 staging generation 失败")
	}
	e.Log("代际 " + g.id + " 已原子登记就绪（未修改现网文件），请运行 ./homenet apply 备份并原子发布。")
	return ExitOK
}
