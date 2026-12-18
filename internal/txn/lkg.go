package txn

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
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

// Use the compiler's canonical text, never a draft (which may already point
// to another URL), the OpenClash rewrite or the redacted display fingerprint.
// Only the digest is retained, and only inside the private LKG directory.
type subSources map[string]string

func subscriptionSources(raw []byte) subSources {
	keys := subSources{}
	_, section, ok := bytes.Cut(raw, []byte("proxy-providers:\n"))
	if !ok {
		return keys
	}
	var name string
	for line := range bytes.Lines(section) {
		if !bytes.HasPrefix(line, []byte("  ")) {
			break
		}
		if !bytes.HasPrefix(line, []byte("    ")) {
			name = ""
			if id, ok := bytes.CutPrefix(line, []byte("  sub_")); ok {
				if id, ok = bytes.CutSuffix(id, []byte(":\n")); ok && intent.ValidID(string(id)) {
					name = "sub_" + string(id)
				}
			}
		} else if url, ok := bytes.CutPrefix(line, []byte("    url: \"")); ok && name != "" {
			if url, ok = bytes.CutSuffix(url, []byte("\"\n")); ok && len(url) > 0 {
				keys[name] = platform.SHA256Hex(url)
			}
			name = ""
		}
	}
	return keys
}

func (e *Engine) activeSources() subSources {
	return subscriptionSources(platform.ReadInspectionCache(e.v4Target(), maxSeedBytes))
}

// Only a replacement must prove its provider before committing. An
// unrelated expired subscription retains the existing warning behaviour.
func (e *Engine) replacementsReady(nodes map[string]int) bool {
	for name, key := range e.newSubs {
		if old := e.oldSubs[name]; old != "" && old != key && nodes[name] < 1 {
			e.sourceWarning("更换链接的订阅未确认有可用节点，恢复原配置")
			return false
		}
	}
	return true
}

func (e *Engine) lkgFile(name, key string) string {
	return filepath.Join(e.lkgDir(), name+".yaml."+key)
}

// OpenClash fixes the live filename by provider ID. Park that slot on a
// source change, before the core sees the new URL. A parked live file is
// separate from a verified backup. The owner marker also covers a failed
// hot reload where the candidate was never published as the active config.
func (e *Engine) alignSubscriptions(old, next subSources) bool {
	if len(next) == 0 && len(old) == 0 {
		return true
	}
	for _, dir := range []string{e.lkgDir(), e.providerDir()} {
		if fi, err := os.Lstat(dir); !os.IsNotExist(err) && (err != nil || !fi.IsDir()) {
			return false
		}
	}
	align := func(name, key string) bool {
		owner := filepath.Join(e.lkgDir(), name+".owner")
		before := old[name]
		if b, err := platform.ReadRegularFile(owner, 64); err == nil {
			if len(b) != 64 || !seedID(string(b)) {
				return false
			}
			before = string(b)
		} else if !os.IsNotExist(err) {
			return false
		}
		live := filepath.Join(e.providerDir(), name+".yaml")
		parked := e.lkgFile(name, key) + ".park"
		if before == key && !nonEmptyFile(parked) {
			return true
		}
		exists, err := platform.RegularFileExists(live)
		if err != nil {
			return false
		}
		if (before == key && exists) || (key == "" && !exists) {
			return true
		}
		if platform.EnsurePrivateDir(e.lkgDir()) != nil {
			return false
		}
		if exists && before != key {
			park := e.lkgFile(name, before) + ".park"
			if before == "" {
				park = e.lkgFile(name, "unbound")
			} else if old[name] != before {
				// The core may have written a failed candidate. Never use
				// that file as a seed when retrying the rejected URL.
				park = e.lkgFile(name, "failed")
			}
			if occupied, err := platform.RegularFileExists(park); err != nil || (occupied && before == "") || os.Rename(live, park) != nil {
				return false
			}
		}
		if key == "" { // deleted: keep the latest live cache for the old source only
			return true
		}
		if before != key && platform.WritePrivateIfChanged(owner, []byte(key)) != nil {
			return false
		}
		if nonEmptyFile(parked) {
			// A concurrent writer filling the live slot must not be clobbered.
			if ok, _ := platform.RegularFileExists(parked); !ok || os.MkdirAll(e.providerDir(), 0700) != nil ||
				os.Link(parked, live) != nil || os.Remove(parked) != nil {
				return false
			}
		}
		return true
	}
	for name, key := range next {
		if !align(name, key) {
			return false
		}
	}
	// Preserve removed IDs before the old config disappears. The live
	// provider may be newer than the last successful apply's backup.
	for name := range old {
		if next[name] == "" && !align(name, "") {
			return false
		}
	}
	return true
}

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
func (e *Engine) saveLKG(nodes map[string]int, keys subSources) {
	lkg := e.lkgDir()
	saved := 0
	for name, n := range nodes {
		f := filepath.Join(e.providerDir(), name+".yaml")
		if keys[name] == "" || n < 1 || !nonEmptyFile(f) {
			continue
		}
		if err := platform.EnsurePrivateDir(lkg); err != nil {
			e.cacheWarning("备份", platform.CacheWriteError(err))
			break
		}
		dst := e.lkgFile(name, keys[name])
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
func (e *Engine) restoreLKGIfBroken(keys subSources) {
	if st, err := os.Lstat(e.lkgDir()); err != nil || !st.IsDir() {
		if !os.IsNotExist(err) {
			e.cacheWarning("恢复", platform.CacheFailed)
		}
		return
	}
	for name, key := range keys {
		f := e.lkgFile(name, key)
		if !isFile(f) || !nonEmptyFile(f) {
			continue
		}
		dst := filepath.Join(e.providerDir(), name+".yaml")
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
