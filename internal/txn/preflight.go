package txn

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

type verifiedGen struct {
	GenerationID string `json:"generation_id"`
	ConfigPath   string `json:"config_path"`
	LandingPath  string `json:"landing_path"`
	HighRiskPath string `json:"high_risk_path"`
}

func (e *Engine) ruleLink() string { return filepath.Join(e.Env.RuleDir, "high_risk_custom.yaml") }

func (e *Engine) nonRootRefused() bool {
	return !e.Env.ApplyAllowNonroot && platform.EUID() != 0
}

// preflightFor dispatches the preflight by mode (v3 unchanged).
func (e *Engine) preflightFor(ctx context.Context, md compiler.Mode) (string, bool) {
	if !md.V4() {
		return e.applyPreflight(ctx)
	}
	if !e.applyV4Preflight(md) {
		return "", false
	}
	gid := e.v4.staged.Manifest.GenerationID
	e.GenerationOut = gid
	return gid, true
}

// applyPreflight ports apply_preflight (homenet:450-494). The Go engine has
// no ruby/python dependency, so require_python / require_ruby_safe_yaml are
// intentionally not checked. Returns the bound generation id; ok=false means
// the [ERR] line was printed (exit 1).
func (e *Engine) applyPreflight(ctx context.Context) (string, bool) {
	e.Log("[preflight] 执行上线前全量预检...")
	if isFile(e.backup("pending")) || isFile(e.backup("tx-state.json")) {
		e.Err("preflight 失败：检测到未完成事务标记 (" + e.backup("pending") + ")，请先执行 ./homenet rollback 完成恢复！")
		return "", false
	}
	if e.nonRootRefused() {
		e.Err("preflight 失败：homenet apply 需要 root 权限")
		return "", false
	}
	if platform.LookPath("uci") == "" {
		e.Err("preflight 失败：未检测到 OpenWrt uci 工具")
		return "", false
	}
	if !isExecutable(e.Env.OpenClashInit) {
		e.Err("preflight 失败：未检测到可执行 " + e.Env.OpenClashInit)
		return "", false
	}
	res := policy.StagingVerify(e.Env.StagingDir, e.Env.SecretsFile, e.Env.TargetCfg, e.Env.LandingFile, e.Env.HighRiskFile, e.ruleLink())
	out, errText, code := res.OutText, res.ErrText, res.Code
	e.stderrRaw(errText)
	var g verifiedGen
	if code != 0 || json.Unmarshal([]byte(out), &g) != nil {
		e.Err("preflight 失败：staging 代际核验未通过，请先重新执行 ./homenet sync")
		return "", false
	}
	if msg := e.checkGeneration(ctx, g); msg != "" {
		e.Err(msg)
		return "", false
	}
	_ = os.MkdirAll(e.Env.BackupDir, 0o700)
	_ = os.Chmod(e.Env.BackupDir, 0o700)
	if st, err := os.Stat(e.Env.SecretsFile); err == nil && st.Mode().IsRegular() {
		if m := fmt.Sprintf("%o", st.Mode().Perm()); m != "600" && m != "400" {
			e.Err("preflight 失败：" + e.Env.SecretsFile + " 权限为 " + m + "，请先收紧为 600")
			return "", false
		}
	}
	e.Log("[preflight] 全量预检通过（已绑定 generation=" + g.GenerationID + "）。")
	return g.GenerationID, true
}

func (e *Engine) checkGeneration(ctx context.Context, g verifiedGen) string {
	if g.GenerationID == "" || !nonEmptyFile(g.ConfigPath) {
		return "preflight 失败：代际主配置无效 (" + g.ConfigPath + ")"
	}
	if !nonEmptyFile(g.LandingPath) {
		return "preflight 失败：代际落地节点无效 (" + g.LandingPath + ")"
	}
	if b, err := os.ReadFile(g.ConfigPath); err == nil && strings.Contains(string(b), "<INPUT_") {
		return "preflight 失败：待发布配置仍含 <INPUT_...> 占位符"
	}
	if isExecutable(e.Env.CoreBin) && !e.corePrecheck(ctx, g.ConfigPath, g.LandingPath, g.HighRiskPath) {
		return "preflight 失败：内核 -t 静态校验未通过"
	}
	return ""
}

// corePrecheck ports run_core_precheck (homenet:264-296): `$CORE_BIN -d
// <dir> -t -f <cfg>` with the low-memory Go runtime knobs; staging configs
// are checked inside a private temp dir of symlinked assets.
func (e *Engine) corePrecheck(ctx context.Context, cfg, landing, highRisk string) bool {
	if e.CorePrecheck != nil {
		return e.CorePrecheck(ctx, cfg, landing, highRisk)
	}
	if !isExecutable(e.Env.CoreBin) {
		return true
	}
	dir := e.Env.OpenClashDir
	if strings.HasPrefix(cfg, strings.TrimRight(e.Env.StagingDir, "/")+"/") {
		tmp, err := e.precheckDir(landing, highRisk)
		if err != nil {
			return false
		}
		defer e.releaseTemp(tmp)
		dir = tmp
	}
	env := append(os.Environ(),
		"GOGC="+envOr("CORE_PRECHECK_GOGC", "10"),
		"GOMEMLIMIT="+envOr("CORE_PRECHECK_GOMEMLIMIT", "24MiB"),
		"GOMAXPROCS="+envOr("CORE_PRECHECK_GOMAXPROCS", "1"))
	out, errb, code, err := platform.ExecRunner{Env: env}.Run(ctx, e.Env.CoreBin, []string{"-d", dir, "-t", "-f", cfg}, nil)
	e.passthrough(out, errb)
	return err == nil && code == 0
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// precheckDir creates the homenet-precheck.* dir through the engine temp
// registry (CleanupTemps removes it if a signal ends the process before the
// caller's deferred releaseTemp runs).
func (e *Engine) precheckDir(landing, highRisk string) (string, error) {
	return e.newTempDir("homenet-precheck.", func(tmp string) { e.fillPrecheckDir(tmp, landing, highRisk) })
}

func (e *Engine) fillPrecheckDir(tmp, landing, highRisk string) {
	_ = os.Chmod(tmp, 0o700)
	_ = os.MkdirAll(filepath.Join(tmp, "sec_providers"), 0o700)
	_ = os.MkdirAll(filepath.Join(tmp, "rule_provider"), 0o700)
	link := func(src, dst string) {
		if _, err := os.Stat(src); err == nil {
			_ = os.Remove(dst)
			_ = os.Symlink(src, dst)
		}
	}
	// v3 links SecDir/airport_* under sec_providers/; v4 sub_* caches live
	// in proxy_provider/ and are linked under the ./proxy_provider/ path
	// the v4 config names (P2-5).
	cacheDir, cacheSub := e.Env.SecDir, "sec_providers"
	if e.v4 != nil {
		cacheDir, cacheSub = e.providerDir(), "proxy_provider"
		_ = os.MkdirAll(filepath.Join(tmp, cacheSub), 0o700)
	}
	for _, pat := range []struct{ glob, sub string }{
		{filepath.Join(e.Env.OpenClashDir, "*.mmdb"), ""}, {filepath.Join(e.Env.OpenClashDir, "*.dat"), ""},
		{filepath.Join(cacheDir, e.lkgGlob()), cacheSub}, {filepath.Join(e.Env.RuleDir, "*.mrs"), "rule_provider"},
	} {
		matches, _ := filepath.Glob(pat.glob)
		for _, f := range matches {
			link(f, filepath.Join(tmp, pat.sub, filepath.Base(f)))
		}
	}
	if isFile(landing) {
		link(landing, filepath.Join(tmp, "sec_providers", "landing_nodes.yaml"))
	}
	if highRisk != "" && isFile(highRisk) {
		link(highRisk, filepath.Join(tmp, "rule_provider", "high_risk_custom.yaml"))
	}
}

// passthrough forwards a child's captured streams unchanged (bash runs these
// children in the foreground without capturing).
func (e *Engine) passthrough(out, errb []byte) {
	if len(out) > 0 && e.Out != nil {
		e.Out(string(out))
	}
	e.stderrRaw(string(errb))
}
