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

// validProviderCache ports is_valid_provider_cache (homenet:1816-1825).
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

// saveLKG ports save_lkg_provider_caches.
func (e *Engine) saveLKG() {
	lkg := filepath.Join(e.Env.SecDir, ".lkg")
	saved := 0
	for _, dir := range []string{e.Env.SecDir, filepath.Join(e.Env.OpenClashDir, "proxy_provider")} {
		matches, _ := filepath.Glob(filepath.Join(dir, "airport_*.yaml"))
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
	}
	if saved > 0 {
		e.Log("已备份 " + strconv.Itoa(saved) + " 份有效机场订阅缓存至 LKG 目录: " + lkg + " (chmod 600)")
	}
}

// restoreLKGIfBroken ports restore_lkg_provider_caches_if_broken.
func (e *Engine) restoreLKGIfBroken() {
	lkg := filepath.Join(e.Env.SecDir, ".lkg")
	matches, _ := filepath.Glob(filepath.Join(lkg, "airport_*.yaml"))
	for _, f := range matches {
		if !isFile(f) || !validProviderCache(f) {
			continue
		}
		base := filepath.Base(f)
		dst := filepath.Join(e.Env.SecDir, base)
		if !validProviderCache(dst) {
			_ = os.MkdirAll(e.Env.SecDir, 0o700)
			_ = os.Chmod(e.Env.SecDir, 0o700)
			if copyAtomic(f, dst) {
				e.Warn("检测到订阅缓存缺失或损坏 (" + dst + ")，已自动从 LKG 恢复 (" + f + ", chmod 600)")
			}
		}
		legacy := filepath.Join(e.Env.OpenClashDir, "proxy_provider", base)
		if isFile(legacy) && !validProviderCache(legacy) && copyAtomic(f, legacy) {
			e.Warn("检测到旧路径订阅缓存损坏 (" + legacy + ")，已自动从 LKG 恢复 (chmod 600)")
		}
	}
}

// trimOut mirrors bash command substitution (trailing newlines stripped).
func trimOut(b []byte) string { return strings.TrimRight(string(b), "\n") }
