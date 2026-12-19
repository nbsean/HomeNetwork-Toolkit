package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Locate is the 1:1 port of bash `_locate_runtime_core_and_cfg`
// (homenet:497-727): core identity (pid + /proc stat starttime) and the
// managed active config, strictly from /proc NUL cmdline + exe + cwd, never
// falling back to TARGET_CFG. Error tokens are the bash _RT_LOCATE_ERR set.
type LocateEnv struct {
	OpenClashDir     string
	CoreBin          string
	RuntimeActiveCfg string // RUNTIME_ACTIVE_CFG
	RuntimeProcCmd   string // RUNTIME_PROC_CMD (CLI only, /bin/sh -c)
	ProcRoot         string // RUNTIME_PROC_ROOT (default /proc)
	ProbeServiceSet  bool   // PROBE_SERVICE_CMD non-empty
}

// CoreIdentity is the located core: PID/Ticks are "mock"/"mock_svc" for the
// env-driven seams exactly like bash.
type CoreIdentity struct {
	PID, Ticks, Cfg string
}

const maxRuntimeCfgBytes = 10485760

// validateManagedCfg ports validate_managed_cfg: returns (realpath, "") or
// ("", errToken).
func validateManagedCfg(ocDir, path string) (string, string) {
	if path == "" || hasCtl(path) {
		return "", "runtime_config_path"
	}
	li, err := os.Lstat(path)
	if err != nil {
		return "", "runtime_config_unreadable"
	}
	if li.Mode()&os.ModeSymlink != 0 {
		return "", "runtime_config_symlink"
	}
	ocReal := realpath(ocDir)
	cfgReal := realpath(path)
	if !within(ocReal, cfgReal) || cfgReal == ocReal {
		return "", "runtime_config_outside_managed"
	}
	st, err := os.Stat(cfgReal)
	if err != nil || !st.Mode().IsRegular() || !readable(cfgReal) {
		return "", "runtime_config_unreadable"
	}
	if st.Size() <= 0 || st.Size() > maxRuntimeCfgBytes {
		return "", "runtime_config_size"
	}
	return cfgReal, ""
}

func hasCtl(s string) bool {
	for _, r := range s {
		if r < 32 {
			return true
		}
	}
	return false
}

// realpath mirrors Python os.path.realpath (non-strict: unresolvable tail
// components are kept lexically).
func realpath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		return r
	}
	dir, base := filepath.Split(abs)
	if dir == abs || dir == "" {
		return abs
	}
	return filepath.Join(realpath(filepath.Clean(dir)), base)
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

func readable(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func extractF(toks []string) string {
	for i, t := range toks {
		if t == "-f" && i+1 < len(toks) {
			return toks[i+1]
		}
		if strings.HasPrefix(t, "-f=") && len(t) > 3 {
			return t[3:]
		}
	}
	return ""
}

func (e *LocateEnv) abs(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(e.OpenClashDir, p)
}

// Locate runs the bash decision chain. inApply mirrors arg 1; explicitCfg
// arg 2 (probe fallback only when PROBE_SERVICE_CMD is set outside apply).
func Locate(ctx context.Context, e LocateEnv, inApply bool, explicitCfg string) (CoreIdentity, string) {
	if e.ProcRoot == "" {
		e.ProcRoot = "/proc"
	}
	if e.RuntimeActiveCfg != "" {
		if v, errTok := validateManagedCfg(e.OpenClashDir, e.abs(e.RuntimeActiveCfg)); errTok != "" {
			return CoreIdentity{}, errTok
		} else {
			return CoreIdentity{"mock", "mock", v}, ""
		}
	}
	if e.RuntimeProcCmd != "" {
		return e.locateFromProcCmd(ctx, inApply, explicitCfg)
	}
	return e.locateFromProc(inApply, explicitCfg)
}

// fallbackExplicit ports try_fallback_explicit; ok=false means "no fallback".
func (e *LocateEnv) fallbackExplicit(inApply bool, explicitCfg string) (CoreIdentity, string, bool) {
	if inApply || !e.ProbeServiceSet || explicitCfg == "" {
		return CoreIdentity{}, "", false
	}
	v, errTok := validateManagedCfg(e.OpenClashDir, e.abs(explicitCfg))
	if errTok != "" {
		return CoreIdentity{}, errTok, true
	}
	return CoreIdentity{"mock_svc", "mock_svc", v}, "", true
}

func (e *LocateEnv) withFallback(inApply bool, explicitCfg, errTok string) (CoreIdentity, string) {
	if id, fe, ok := e.fallbackExplicit(inApply, explicitCfg); ok {
		return id, fe
	}
	return CoreIdentity{}, errTok
}

func (e *LocateEnv) locateFromProcCmd(ctx context.Context, inApply bool, explicitCfg string) (CoreIdentity, string) {
	out, _ := platform.RunShell(ctx, e.RuntimeProcCmd)
	var cands []string
	for _, raw := range strings.Split(string(out), "\n") {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		toks, ok := shlexSplit(s)
		if !ok {
			toks = strings.Fields(s)
		}
		cands = append(cands, extractF(toks))
	}
	if len(cands) == 0 {
		return e.withFallback(inApply, explicitCfg, "runtime_config_path")
	}
	if len(cands) > 1 {
		return CoreIdentity{}, "runtime_core_ambiguous"
	}
	if cands[0] == "" {
		return e.withFallback(inApply, explicitCfg, "runtime_config_path")
	}
	v, errTok := validateManagedCfg(e.OpenClashDir, e.abs(cands[0]))
	if errTok != "" {
		return e.withFallback(inApply, explicitCfg, errTok)
	}
	return CoreIdentity{"mock", "mock", v}, ""
}
