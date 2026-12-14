// SPDX-License-Identifier: GPL-3.0-or-later
package txn

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

var pinnedCache = regexp.MustCompile(`^hn-([a-f0-9]{40})-[a-z0-9][a-z0-9_!.-]*_domain\.mrs$`)

type ruleHistory struct {
	Current  string
	Previous string
	Files    map[string]int64
	Active   []string `json:"active,omitempty"`
	Prior    []string `json:"prior,omitempty"`
}

// Record only caches seen in successfully promoted compiler output. Never
// infer ownership from a directory listing. Keep the previous revision even
// when a release temporarily uses no compacted rules.
func (e *Engine) retainRules(now time.Time) {
	dir := e.Env.RuleDir
	if dir == "" {
		return
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return
	}
	raw, err := platform.ReadRegularFile(e.v4Target(), maxSeedBytes)
	if err != nil || e.v4.staged.Manifest.ConfigSHA256 != policy.SHA256Bytes(raw) {
		return
	}
	path := filepath.Join(dir, ".homenet-rule-history.json")
	var h ruleHistory
	before, err := platform.ReadRegularFile(path, 1<<20)
	if err != nil && !os.IsNotExist(err) {
		return
	}
	if err == nil && (json.Unmarshal(before, &h) != nil || h.Files == nil) {
		return
	}
	if h.Files == nil {
		h.Files = map[string]int64{}
	}
	var active []string
	rev := ""
	for _, p := range providerPath.FindAllSubmatch(raw, -1) {
		name, ok := strings.CutPrefix(string(p[1]), "rule_provider/")
		m := pinnedCache.FindStringSubmatch(name)
		if ok && m == nil {
			if url := compiler.ManagedRuleURL(name); url != "" && bytes.Contains(raw, []byte(`url: "`+url+`"`)) {
				active = append(active, name)
				h.Files[name] = 0
			}
		}
		if !ok || m == nil {
			continue
		}
		if !bytes.Contains(raw, []byte("@"+m[1]+"/geo/geosite/")) || (rev != "" && rev != m[1]) {
			return
		}
		rev = m[1]
		h.Files[name] = 0
	}
	if len(h.Files) == 0 {
		return
	}
	if rev != "" && rev != h.Current {
		h.Previous, h.Current = h.Current, rev
	}
	slices.Sort(active)
	if !slices.Equal(active, h.Active) {
		h.Prior, h.Active = h.Active, active
	}
	for name, since := range h.Files {
		m := pinnedCache.FindStringSubmatch(name)
		if m == nil && compiler.ManagedRuleURL(name) == "" {
			return
		}
		protected := m != nil && (m[1] == h.Current || m[1] == h.Previous)
		if protected || slices.Contains(h.Active, name) || slices.Contains(h.Prior, name) {
			h.Files[name] = 0
			continue
		}
		if since <= 0 || since > now.Unix() {
			h.Files[name] = now.Unix()
			continue
		}
		if now.Sub(time.Unix(since, 0)) < 7*24*time.Hour {
			continue
		}
		f := filepath.Join(dir, name)
		fi, err := os.Lstat(f)
		if os.IsNotExist(err) {
			delete(h.Files, name)
			continue
		}
		if err != nil || !fi.Mode().IsRegular() || now.Sub(fi.ModTime()) < 7*24*time.Hour || e.ruleReferenced(name) {
			continue
		}
		if os.Remove(f) == nil {
			delete(h.Files, name)
		}
	}
	out, err := json.Marshal(h)
	if err == nil && !bytes.Equal(before, out) && len(out) <= 1<<20 {
		_ = platform.WritePrivateFile(path, out)
	}
}

// Another OpenClash profile or the running copy may still need this cache.
// An unreadable profile is a reason to retain the file.
func (e *Engine) ruleReferenced(name string) bool {
	for _, dir := range []string{e.Env.ConfigDir, e.Env.OpenClashDir} {
		files, err := os.ReadDir(dir)
		if err != nil {
			return true
		}
		for _, item := range files {
			ext := strings.ToLower(filepath.Ext(item.Name()))
			if ext != ".yaml" && ext != ".yml" {
				continue
			}
			data, err := platform.ReadRegularFile(filepath.Join(dir, item.Name()), maxSeedBytes)
			if err != nil || bytes.Contains(data, []byte(name)) {
				return true
			}
		}
	}
	return false
}
