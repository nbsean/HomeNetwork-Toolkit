// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// v1.6.0 cutover finding: the first v4 start of an adoption downloads every
// subscription cold. The adoption now seeds proxy_provider/sub_<id>.yaml
// from the source provider's own cache (timestamps kept, never overwriting
// a valid v4 cache, never a file outside the OpenClash directory).

func TestAdoptSeedsAirportCaches(t *testing.T) {
	e, _ := newEngine(t, t.TempDir())
	e.Env.OpenClashDir = t.TempDir()
	src := filepath.Join(e.Env.OpenClashDir, "proxy_provider", "flower.yaml")
	os.MkdirAll(filepath.Dir(src), 0o700)
	body := []byte("proxies:\n  - {name: a, type: ss, server: x, port: 1}\n  - {name: b, type: ss, server: x, port: 2}\n")
	os.WriteFile(src, body, 0o600)
	old := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	os.Chtimes(src, old, old)
	// a second provider without a cache, and a path escaping the directory
	seeds := map[string]string{"flower": "./proxy_provider/flower.yaml", "prpr": "./proxy_provider/prpr.yaml", "evil": "../../etc/passwd"}
	n := e.seedAdoptedCaches(seeds, e.providerDir())
	if n != 1 {
		t.Fatalf("seeded %d, want 1", n)
	}
	dst := filepath.Join(e.Env.OpenClashDir, "proxy_provider", "sub_flower.yaml")
	b, err := os.ReadFile(dst)
	fi, _ := os.Stat(dst)
	if err != nil || string(b) != string(body) || !fi.ModTime().Equal(old) {
		t.Fatalf("seed: err=%v same=%v mtime=%v", err, string(b) == string(body), fi.ModTime())
	}
	if _, err := os.Stat(filepath.Join(e.Env.OpenClashDir, "proxy_provider", "sub_evil.yaml")); err == nil {
		t.Fatal("escaping path seeded")
	}
	// an existing valid v4 cache is never overwritten
	os.WriteFile(src, []byte("proxies:\n  - {name: c}\n"), 0o600)
	if e.seedAdoptedCaches(map[string]string{"flower": "./proxy_provider/flower.yaml"}, e.providerDir()) != 0 {
		t.Fatal("valid cache overwritten")
	}
	if b2, _ := os.ReadFile(dst); string(b2) != string(body) {
		t.Fatal("valid cache changed")
	}
}
