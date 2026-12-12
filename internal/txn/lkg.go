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
		if platform.EnsurePrivateDir(lkg) != nil {
			return
		}
		dst := filepath.Join(lkg, filepath.Base(f))
		fi, err := os.Lstat(f)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || int64(int(fi.Size())) != fi.Size() {
			continue
		}
		data, err := platform.ReadRegularFile(f, int(fi.Size()))
		if err != nil || int64(len(data)) != fi.Size() || platform.MatchesPrivateFile(dst, data) {
			continue
		}
		if platform.WritePrivateFile(dst, data) == nil {
			saved++
		}
	}
	if saved > 0 {
		e.Log("已备份 " + strconv.Itoa(saved) + " 份已被内核验证的订阅缓存至 LKG 目录: " + lkg + " (chmod 600)")
	}
}

// restoreLKGIfBroken restores a subscription cache into proxy_provider/
// (the only place the core reads it) when it is missing or empty there; a
// non-empty cache is the core's own (it writes only what it parsed).
func (e *Engine) restoreLKGIfBroken() {
	matches, _ := filepath.Glob(filepath.Join(e.lkgDir(), lkgGlob))
	for _, f := range matches {
		if !isFile(f) || !nonEmptyFile(f) {
			continue
		}
		dst := filepath.Join(e.providerDir(), filepath.Base(f))
		if nonEmptyFile(dst) {
			continue
		}
		_ = os.MkdirAll(e.providerDir(), 0o700)
		if copyAtomic(f, dst) {
			e.Warn("检测到订阅缓存缺失或为空 (" + dst + ")，已自动从 LKG 恢复 (" + f + ", chmod 600)")
		}
	}
}

// trimOut mirrors shell command substitution (trailing newlines stripped).
func trimOut(b []byte) string { return strings.TrimRight(string(b), "\n") }
