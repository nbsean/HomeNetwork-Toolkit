package txn

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// lkgGlob is the v4 subscription cache pattern the LKG backup handles.
const lkgGlob = "sub_*.yaml"

// v2.4.0: the LKG copy of a subscription cache is taken after a passing probe,
// for every sub_* provider the running core reports with at least one node: the
// core parses a subscription before it writes the cache file, so the file it
// runs on is the proven copy, whatever its format (YAML or base64 links). No
// format guessing here (the line patterns rejected base64 subscriptions, which
// were then never backed up and replaced by an old copy).

// providerDir is the OpenClash runtime provider cache directory. OpenClash
// rewrites every proxy-provider path of the running copy to
// ./proxy_provider/<file>, so this is the directory the core reads/writes.
func (e *Engine) providerDir() string { return filepath.Join(e.Env.OpenClashDir, "proxy_provider") }

func (e *Engine) lkgDir() string { return filepath.Join(e.Env.SecDir, ".lkg") }

// Only fixed, deduplicated diagnostics leave the cache boundary. Never
// include provider names or filesystem errors in the task or its log.
func (e *Engine) cacheWarning(action string, status platform.CacheResult) {
	reason := "读写或校验失败"
	switch status {
	case platform.CacheKept:
		return
	case platform.CacheNoSpace:
		reason = "存储空间不足"
	case platform.CacheChanged:
		reason = "目标已变化"
	case platform.CacheNoLink:
		reason = "无法创建硬链接"
	}
	e.sourceWarning("订阅缓存" + action + "未确认（" + reason + "）")
}

// saveLKG copies the cache of every sub_* provider the core reported with at
// least one node in the passing probe (nodes: provider name -> node count).
func (e *Engine) saveLKG(nodes map[string]int) {
	lkg := e.lkgDir()
	saved := 0
	for name, n := range nodes {
		f := filepath.Join(e.providerDir(), name+".yaml")
		if ok, _ := filepath.Match(lkgGlob, name+".yaml"); !ok || n < 1 || !nonEmptyFile(f) {
			continue
		}
		if err := platform.EnsurePrivateDir(lkg); err != nil {
			e.cacheWarning("备份", platform.CacheWriteError(err))
			break
		}
		dst := filepath.Join(lkg, filepath.Base(f))
		switch status := platform.SaveProviderCache(f, dst); status {
		case platform.CacheFilledMissing, platform.CacheFilledEmpty:
			saved++
		default:
			e.cacheWarning("备份", status)
		}
	}
	if saved > 0 {
		e.Log("已备份 " + strconv.Itoa(saved) + " 份已被内核验证的订阅缓存至 LKG 目录 (chmod 600)")
	}
}

// restoreLKGIfBroken restores a subscription cache into proxy_provider/
// (the only place the core reads it) when it is missing or empty there; a
// non-empty cache is the core's own (it writes only what it parsed).
func (e *Engine) restoreLKGIfBroken() {
	if st, err := os.Lstat(e.lkgDir()); err != nil || !st.IsDir() {
		if !os.IsNotExist(err) {
			e.cacheWarning("恢复", platform.CacheFailed)
		}
		return
	}
	matches, _ := filepath.Glob(filepath.Join(e.lkgDir(), lkgGlob))
	for _, f := range matches {
		if !isFile(f) || !nonEmptyFile(f) {
			continue
		}
		dst := filepath.Join(e.providerDir(), filepath.Base(f))
		if nonEmptyFile(dst) {
			continue
		}
		if err := os.MkdirAll(e.providerDir(), 0o700); err != nil {
			e.cacheWarning("恢复", platform.CacheWriteError(err))
			return
		}
		switch status := platform.RestoreRuleCache(f, dst, int(^uint(0)>>1)); status {
		case platform.CacheFilledMissing, platform.CacheFilledEmpty:
			e.Warn("检测到订阅缓存缺失或为空，已自动从 LKG 恢复 (chmod 600)")
		default:
			e.cacheWarning("恢复", status)
		}
	}
}

// trimOut mirrors shell command substitution (trailing newlines stripped).
func trimOut(b []byte) string { return strings.TrimRight(string(b), "\n") }
