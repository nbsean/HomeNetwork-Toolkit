package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

func (e *Engine) nonRootRefused() bool {
	return !e.Env.ApplyAllowNonroot && platform.EUID() != 0
}

// preflightFor is the locked v4 preflight; it binds the generation.
func (e *Engine) preflightFor(_ context.Context, md compiler.Mode) (string, bool) {
	if !e.applyV4Preflight(md) {
		return "", false
	}
	gid := e.v4.staged.Manifest.GenerationID
	e.GenerationOut = gid
	return gid, true
}

// corePrecheck ports run_core_precheck (homenet:264-296): `$CORE_BIN -d
// <dir> -t -f <cfg>` with the low-memory Go runtime knobs; staging configs
// are checked inside a private temp dir of symlinked assets.
func (e *Engine) corePrecheck(ctx context.Context, cfg string) bool {
	if e.CorePrecheck != nil {
		return e.CorePrecheck(ctx, cfg)
	}
	if !isExecutable(e.Env.CoreBin) {
		return true
	}
	dir := e.Env.OpenClashDir
	if strings.HasPrefix(cfg, strings.TrimRight(e.Env.StagingDir, "/")+"/") {
		tmp, err := e.precheckDir()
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
func (e *Engine) precheckDir() (string, error) {
	return e.newTempDir("homenet-precheck.", e.fillPrecheckDir)
}

func (e *Engine) fillPrecheckDir(tmp string) {
	_ = os.Chmod(tmp, 0o700)
	// v4 sub_* caches live in proxy_provider/ and are linked under the
	// ./proxy_provider/ path the v4 config names; geo data and .mrs rule sets
	// next to them.
	for _, d := range []string{"proxy_provider", "rule_provider"} {
		_ = os.MkdirAll(filepath.Join(tmp, d), 0o700)
	}
	link := func(src, dst string) {
		if _, err := os.Stat(src); err == nil {
			_ = os.Remove(dst)
			_ = os.Symlink(src, dst)
		}
	}
	for _, pat := range []struct{ glob, sub string }{
		{filepath.Join(e.Env.OpenClashDir, "*.mmdb"), ""}, {filepath.Join(e.Env.OpenClashDir, "*.dat"), ""},
		{filepath.Join(e.providerDir(), lkgGlob), "proxy_provider"}, {filepath.Join(e.Env.RuleDir, "*.mrs"), "rule_provider"},
	} {
		matches, _ := filepath.Glob(pat.glob)
		for _, f := range matches {
			link(f, filepath.Join(tmp, pat.sub, filepath.Base(f)))
		}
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
