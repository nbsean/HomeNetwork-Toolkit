package txn

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	reHTML      = regexp.MustCompile(`(?i)<!doctype[[:space:]]+html|<html`)
	reProxies   = regexp.MustCompile(`^[[:space:]]*proxies:`)
	reNameEntry = regexp.MustCompile(`^[[:space:]]*-[[:space:]]+(name:|\{[^}]*name[[:space:]]*:)`)
)

// lkgGlob is the v4 subscription cache pattern the LKG backup handles.
const lkgGlob = "sub_*.yaml"

// validProviderCache: non-empty, no HTML in the first 20 lines, a proxies
// key and at least one named entry.
func validProviderCache(f string) bool {
	if !nonEmptyFile(f) {
		return false
	}
	fh, err := os.Open(f)
	if err != nil {
		return false
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n, proxies, entry := 0, false, false
	for sc.Scan() {
		ln := sc.Text()
		if n < 20 && reHTML.MatchString(ln) {
			return false
		}
		n++
		proxies = proxies || reProxies.MatchString(ln)
		entry = entry || reNameEntry.MatchString(ln)
	}
	return proxies && entry
}

// copyAtomic is `cp src tmp && chmod 600 tmp && mv -f tmp dst`.
func copyAtomic(src, dst string) bool {
	b, err := os.ReadFile(src)
	if err != nil {
		return false
	}
	tmp := dst + ".tmp." + strconv.Itoa(os.Getpid())
	if os.WriteFile(tmp, b, 0o600) != nil || os.Chmod(tmp, 0o600) != nil || os.Rename(tmp, dst) != nil {
		_ = os.Remove(tmp)
		return false
	}
	return true
}

// providerDir is the OpenClash runtime provider cache directory. OpenClash
// rewrites every proxy-provider path of the running copy to
// ./proxy_provider/<file>, so this is the directory the core reads/writes.
func (e *Engine) providerDir() string { return filepath.Join(e.Env.OpenClashDir, "proxy_provider") }

func (e *Engine) lkgDir() string { return filepath.Join(e.Env.SecDir, ".lkg") }

// saveLKG keeps a copy of every valid subscription cache before the stop.
func (e *Engine) saveLKG() {
	lkg := e.lkgDir()
	saved := 0
	matches, _ := filepath.Glob(filepath.Join(e.providerDir(), lkgGlob))
	for _, f := range matches {
		if !isFile(f) || !validProviderCache(f) {
			continue
		}
		_ = os.MkdirAll(lkg, 0o700)
		_ = os.Chmod(lkg, 0o700)
		if copyAtomic(f, filepath.Join(lkg, filepath.Base(f))) {
			saved++
		}
	}
	if saved > 0 {
		e.Log("已备份 " + strconv.Itoa(saved) + " 份有效订阅缓存至 LKG 目录: " + lkg + " (chmod 600)")
	}
}

// restoreLKGIfBroken restores a subscription cache into proxy_provider/
// (the only place the core reads it) when it is missing or broken there.
func (e *Engine) restoreLKGIfBroken() {
	matches, _ := filepath.Glob(filepath.Join(e.lkgDir(), lkgGlob))
	for _, f := range matches {
		if !isFile(f) || !validProviderCache(f) {
			continue
		}
		dst := filepath.Join(e.providerDir(), filepath.Base(f))
		if validProviderCache(dst) {
			continue
		}
		_ = os.MkdirAll(e.providerDir(), 0o700)
		if copyAtomic(f, dst) {
			e.Warn("检测到订阅缓存缺失或损坏 (" + dst + ")，已自动从 LKG 恢复 (" + f + ", chmod 600)")
		}
	}
}

// trimOut mirrors shell command substitution (trailing newlines stripped).
func trimOut(b []byte) string { return strings.TrimRight(string(b), "\n") }
