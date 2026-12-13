package runtime

import (
	"os"
	"path/filepath"
	"strings"
)

type procMatch struct {
	pid, dir string
	toks     []string
	ticks    string
}

// allowedCores ports the bash allowed_cores set.
func (e LocateEnv) allowedCores() map[string]bool {
	m := map[string]bool{
		"/etc/openclash/core/clash_meta": true,
		"/etc/openclash/core/clash_tun":  true,
		"/etc/openclash/core/clash":      true,
		"/etc/openclash/clash":           true,
		"/usr/bin/mihomo":                true,
		"/usr/bin/clash":                 true,
	}
	ocReal := realpath(e.OpenClashDir)
	for _, rel := range []string{"core/clash_meta", "core/clash_tun", "core/clash", "clash"} {
		m[filepath.Join(e.OpenClashDir, rel)] = true
		m[filepath.Join(ocReal, rel)] = true
	}
	if e.CoreBin != "" {
		m[e.CoreBin] = true
		m[realpath(e.CoreBin)] = true
	}
	return m
}

func isAllowedCore(allowed map[string]bool, p string) bool {
	if p == "" {
		return false
	}
	return allowed[p] || allowed[realpath(p)]
}

// statTicks parses fields[19] after the last ')' like the bash reference;
// "" when unreadable or non-numeric.
func statTicks(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(b))
	rp := strings.LastIndex(s, ")")
	if rp == -1 || rp+2 > len(s) {
		return ""
	}
	f := strings.Fields(s[rp+2:])
	if len(f) >= 20 && isDigitStr(f[19]) {
		return f[19]
	}
	return ""
}

func isDigitStr(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (e LocateEnv) scanProc() []procMatch {
	ents, err := os.ReadDir(e.ProcRoot)
	if err != nil {
		return nil
	}
	allowed := e.allowedCores()
	// /proc exe targets repeat for BusyBox applets. Resolve a path once per
	// scan. Unreadable exe links still require the original argv fallback.
	checked := map[string]bool{}
	var out []procMatch
	for _, ent := range ents {
		if !isDigitStr(ent.Name()) {
			continue
		}
		dir := filepath.Join(e.ProcRoot, ent.Name())
		exe, linkErr := os.Readlink(filepath.Join(dir, "exe"))
		if linkErr == nil && exe != "" {
			ok, seen := checked[exe]
			if !seen {
				ok = isAllowedCore(allowed, exe)
				checked[exe] = ok
			}
			if !ok {
				continue
			}
		}
		raw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil {
			continue
		}
		var toks []string
		for _, x := range strings.Split(string(raw), "\x00") {
			if x != "" {
				toks = append(toks, x)
			}
		}
		if len(toks) == 0 {
			continue
		}
		if (linkErr != nil || exe == "") && !isAllowedCore(allowed, toks[0]) {
			continue
		}
		out = append(out, procMatch{ent.Name(), dir, toks, statTicks(dir)})
	}
	return out
}

func (e LocateEnv) locateFromProc(inApply bool, explicitCfg string) (CoreIdentity, string) {
	matches := e.scanProc()
	if len(matches) == 0 {
		return e.withFallback(inApply, explicitCfg, "runtime_config_path")
	}
	if len(matches) > 1 {
		return CoreIdentity{}, "runtime_core_ambiguous"
	}
	m := matches[0]
	if !isDigitStr(m.pid) || !isDigitStr(m.ticks) {
		return CoreIdentity{}, "runtime_core_stat_unreadable"
	}
	fpath := extractF(m.toks)
	if fpath == "" {
		return CoreIdentity{}, "runtime_config_path"
	}
	if !filepath.IsAbs(fpath) {
		cwd, err := os.Readlink(filepath.Join(m.dir, "cwd"))
		if err != nil {
			return CoreIdentity{}, "runtime_config_cwd_unreadable"
		}
		fpath = filepath.Join(cwd, fpath)
	}
	v, errTok := validateManagedCfg(e.OpenClashDir, fpath)
	if errTok != "" {
		return CoreIdentity{}, errTok
	}
	return CoreIdentity{m.pid, m.ticks, v}, ""
}

// IdentityUnchanged ports verify_core_identity_unchanged: a non-numeric
// expected pid (mock seams) passes; otherwise the core is re-located and pid,
// ticks and cfg must all be identical.
func IdentityUnchanged(cur func() (CoreIdentity, string), exp CoreIdentity) string {
	if exp.Ticks == "unknown" {
		return "runtime_core_stat_unreadable"
	}
	if !isDigitStr(exp.PID) {
		return ""
	}
	if !isDigitStr(exp.Ticks) {
		return "runtime_core_stat_unreadable"
	}
	now, errTok := cur()
	if errTok != "" {
		return errTok
	}
	if !isDigitStr(now.PID) || !isDigitStr(now.Ticks) {
		return "runtime_core_stat_unreadable"
	}
	if now != exp {
		return "runtime_core_identity_changed"
	}
	return ""
}
