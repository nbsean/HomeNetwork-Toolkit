package txn

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v3 -> v4 provider cache seed (FW2 F1). The first v4 apply has no
// sub_<id>.yaml cache, so the core must download every subscription cold
// inside its start window; a slow or refused fetch leaves 0 nodes and the
// probe rolls back. When a v4 airport points at exactly the URL of a v3
// subscription, the v3 cache of that subscription is a valid seed.
//
// Timing: seedV4Caches runs after `openclash stop` succeeded and before
// promote/start. The v3 core is stopped, so its provider files are
// quiescent (no refresh can be mid-write while we read them), and the seed
// is in place before the v4 core's first load. The seed never fails the
// transaction: every problem is one warning (id, count, reason code) and
// apply continues. Nothing is ever logged from the URL, the cache body or a
// node credential.

// maxSeedBytes caps a seed source (the runtime policy ceiling, 4 MiB).
const maxSeedBytes = policy.MaxRuntimePolicyBytes

// v3Sub is one v3 subscription: its provider name suffix and URL.
type v3Sub struct{ name, url string }

// v3Subs lists the v3 subscriptions in render order (primary, then the
// backups), with the provider names the v3 renderer gives them:
// airport_primary and airport_<backups[i].name> (render_build.go
// injectBackupProviders; names restricted to [A-Za-z0-9_], never
// "primary"). ok=false when the v3 secrets file is absent or unparsable.
func (e *Engine) v3Subs() ([]v3Sub, bool) {
	if !isFile(e.Env.SecretsFile) {
		return nil, false
	}
	s, err := policy.ParseSecretsYAML(e.Env.SecretsFile)
	if err != nil {
		return nil, false
	}
	var out []v3Sub
	if u := seedURL(s.SubPrimary); u != "" {
		out = append(out, v3Sub{"primary", u})
	}
	for _, b := range s.SubBackups {
		n := strings.TrimSpace(b["name"])
		if u := seedURL(b["url"]); u != "" && v3BackupName(n) {
			out = append(out, v3Sub{n, u})
		}
	}
	return out, true
}

// seedURL is the only normalization applied before comparing URLs:
// surrounding whitespace is removed (both sides already strip it); case and
// percent-encoding are kept, so equality is exact.
func seedURL(u string) string { return strings.TrimSpace(u) }

func v3BackupName(n string) bool {
	if n == "" || strings.EqualFold(n, "primary") {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

func seedID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

// seedNodes validates a provider cache body: not an HTML/error page, a
// single bounded YAML mapping, a proxies sequence with at least one entry
// that has a non-empty name. Returns the named-entry count or a reason.
func seedNodes(b []byte) (int, string) {
	if len(strings.TrimSpace(string(b))) == 0 {
		return 0, "cache_empty"
	}
	head := string(b)
	if len(head) > 4096 {
		head = head[:4096]
	}
	if reHTML.MatchString(head) {
		return 0, "cache_html"
	}
	root, err := policy.ParseBoundedYAML(b, maxSeedBytes, policy.MaxYAMLAliases)
	if err != nil || root.Kind != policy.YMap {
		return 0, "cache_unparsable"
	}
	var px *policy.BoundedNode
	for i, k := range root.Keys {
		if k == "proxies" {
			px = root.Vals[i]
		}
	}
	if px == nil || px.Kind != policy.YSeq {
		return 0, "cache_no_proxies"
	}
	n := 0
	for _, it := range px.Items {
		if it.Kind != policy.YMap {
			continue
		}
		for i, k := range it.Keys {
			if k == "name" && it.Vals[i].Kind == policy.YScalar && strings.TrimSpace(it.Vals[i].Value) != "" {
				n++
				break
			}
		}
	}
	if n == 0 {
		return 0, "cache_zero_nodes"
	}
	return n, ""
}

// readSeed reads a regular (non-symlink) cache file and validates it. fi is
// the fstat of the descriptor that was read, so the times copied to the
// seed belong to these bytes (no second stat by path, no TOCTOU).
func readSeed(path string) ([]byte, os.FileInfo, int, string) {
	b, fi, err := platform.ReadRegularFileInfo(path, maxSeedBytes)
	switch {
	case os.IsNotExist(err):
		return nil, nil, 0, "cache_missing"
	case err == platform.ErrTooLarge:
		return nil, nil, 0, "cache_too_large"
	case err != nil:
		return nil, nil, 0, "cache_unreadable"
	}
	n, why := seedNodes(b)
	return b, fi, n, why
}

// seedV4Caches seeds proxy_provider/sub_<id>.yaml for every v4 airport
// whose subscription URL equals a v3 subscription URL. Best effort.
func (e *Engine) seedV4Caches() {
	if e.v4 == nil || e.v4.mode.Vault == nil {
		return
	}
	airports, _ := e.v4.mode.Intent.Doc["airports"].([]any)
	if len(airports) == 0 {
		return
	}
	subs, haveV3 := e.v3Subs()
	for _, a := range airports {
		m, _ := a.(map[string]any)
		id, _ := m["id"].(string)
		ref, _ := m["subscription_ref"].(string)
		if !seedID(id) {
			continue
		}
		if n, why := e.seedOne(id, ref, subs, haveV3); why != "" {
			e.Warn("v4 订阅缓存种子未生效: sub_" + id + "（原因: " + why + ", 候选: " + strconv.Itoa(n) + "），将由内核在线拉取")
		}
	}
}

// seedOne returns the number of matching v3 candidates and a reason code
// ("" on success or when a valid cache is already in place).
func (e *Engine) seedOne(id, ref string, subs []v3Sub, haveV3 bool) (int, string) {
	dst := filepath.Join(e.providerDir(), "sub_"+id+".yaml")
	if exists, err := platform.RegularFileExists(dst); err != nil {
		return 0, "target_not_regular"
	} else if exists {
		if _, _, _, why := readSeed(dst); why == "" {
			return 0, "" // a valid cache is never overwritten
		}
	}
	if !haveV3 {
		return 0, "v3_secrets_unavailable"
	}
	c, ok := e.v4.mode.Vault.Cred(ref)
	if !ok || c.Type != vault.TypeURL || seedURL(c.Value) == "" {
		return 0, "credential_unavailable"
	}
	want, cands, reason := seedURL(c.Value), 0, ""
	for _, s := range subs {
		if s.url != want {
			continue
		}
		cands++
		base := "airport_" + s.name + ".yaml"
		for _, dir := range []string{e.providerDir(), e.Env.SecDir} {
			b, fi, n, why := readSeed(filepath.Join(dir, base))
			if why != "" {
				if reason == "" || reason == "cache_missing" {
					reason = why
				}
				continue
			}
			if os.MkdirAll(e.providerDir(), 0o700) != nil || platform.WritePrivateFile(dst, b) != nil {
				return cands, "write_failed"
			}
			// Keep the source atime/mtime: mihomo refetches at start only
			// when time.Since(mtime) > interval, so a fresh mtime would hide
			// a stale v3 cache for a whole interval. Chtimes runs after the
			// rename so WriteFileAtomic stays generic and the times land on
			// the final inode (a just-written 0600 file in a root-only dir).
			// On failure the validated seed is kept (mtime=now is the old
			// behaviour, still a usable cache) and one warning is logged.
			if os.Chtimes(dst, platform.AccessTime(fi), fi.ModTime()) != nil {
				e.Warn("v4 订阅缓存种子未保留源时间: sub_" + id + "（原因: mtime_copy_failed）")
			}
			e.Log("v4 订阅缓存种子: sub_" + id + " <- " + base + "（" + strconv.Itoa(n) + " 个节点, chmod 600）")
			return cands, ""
		}
	}
	if cands == 0 {
		return 0, "no_v3_url_match"
	}
	return cands, reason
}
