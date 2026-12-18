// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSubscriptionCacheReadOnlyReview(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	sec := t.TempDir()
	b.env = append(b.env, "SEC_DIR="+sec)
	dir := filepath.Join(sec, ".lkg")
	key := strings.Repeat("a", 64)
	if os.Mkdir(dir, 0700) != nil || os.WriteFile(filepath.Join(dir, "sub_private.yaml."+key), []byte("CANARY"), 0600) != nil {
		t.Fatal("cache fixture")
	}
	before := dirDigest(t, dir)
	if b.ok("network_review", map[string]any{"query": ""})["sub_cache"] != nil {
		t.Fatal("background review should not enumerate subscription backups")
	}
	result := b.ok("network_review", map[string]any{"query": "recovery:"})
	usage, ok := result["sub_cache"].(map[string]any)
	raw := js(t, usage)
	if !ok || usage["verified_bytes"] != float64(6) || usage["partial"] != false ||
		strings.Contains(raw, "private") || strings.Contains(raw, key) || dirDigest(t, dir) != before {
		t.Fatal("unexpected cache usage response or write")
	}
}
