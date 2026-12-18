//go:build linux

package txn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// Provider cache validation, the LKG copy in proxy_provider/ and the
// precheck links. Synthetic values only (.invalid hosts, fake canaries).

const (
	seedNodePw = "SynthNodePw-CANARY-55"
	seedValid  = "proxies:\n  - name: \"HK 01\"\n    type: ss\n    server: 203.0.113.7\n    port: 443\n    password: \"" + seedNodePw + "\"\n  - {name: \"JP 02\", type: ss, server: 203.0.113.8, port: 443}\n"
)

// lkgBox is a box bound to its v4 mode (as after preflight).
func lkgBox(t *testing.T) (*box, *Engine, *sink) {
	t.Helper()
	b := newBox(t)
	e, s := b.engine(true)
	md := compiler.DetectMode(b.etc)
	if !md.V4() {
		t.Fatalf("mode %s", md.Kind)
	}
	e.v4 = &v4State{mode: md}
	os.MkdirAll(filepath.Join(b.oc, "proxy_provider"), 0o700)
	return b, e, s
}

func pp(b *box, name string) string { return filepath.Join(b.oc, "proxy_provider", name) }

func TestSeedNodesRejectsInvalidCaches(t *testing.T) {
	for want, body := range map[string]string{
		"cache_html":       "<html><body>403 Forbidden</body></html>\n",
		"cache_empty":      "",
		"cache_no_proxies": "proxy-groups:\n  - name: x\n",
		"cache_zero_nodes": "proxies: []\n",
		"cache_unparsable": "proxies:\n  - name: [\n",
	} {
		if n, why := seedNodes([]byte(body)); n != 0 || why != want {
			t.Fatalf("%s: got %d %q", want, n, why)
		}
	}
	if n, why := seedNodes([]byte("proxies:\n  - {type: ss}\n  - name: \"\"\n")); n != 0 || why != "cache_zero_nodes" {
		t.Fatalf("nameless entries: %d %s", n, why)
	}
	if n, why := seedNodes([]byte(seedValid)); n != 2 || why != "" {
		t.Fatalf("valid cache: %d %s", n, why)
	}
}

func TestReadSeedRefusesSymlinkAndOversize(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.yaml")
	os.WriteFile(real, []byte(seedValid), 0o600)
	link := filepath.Join(dir, "link.yaml")
	os.Symlink(real, link)
	if _, _, _, why := readSeed(link); why != "cache_unreadable" {
		t.Fatalf("symlink: %q", why)
	}
	big := filepath.Join(dir, "big.yaml")
	os.WriteFile(big, []byte(seedValid+"#"+strings.Repeat("x", maxSeedBytes)+"\n"), 0o600)
	if _, _, _, why := readSeed(big); why != "cache_too_large" {
		t.Fatalf("oversize: %q", why)
	}
	if _, _, _, why := readSeed(filepath.Join(dir, "absent.yaml")); why != "cache_missing" {
		t.Fatalf("missing: %q", why)
	}
}

var testSources = subSources{"sub_a": "a", "sub_b": "b", "sub_c": "c", "sub_private": "private"}

func TestLKGUsesProxyProvider(t *testing.T) {
	b, e, s := lkgBox(t)
	// v2.4.0: a base64 link list (not YAML) is a valid cache when the core reports nodes for it
	const b64 = "dHJvamFuOi8vcHdAMjAzLjAuMTEzLjk6NDQzI0hLJTIwMDEK\n"
	os.WriteFile(pp(b, "sub_a.yaml"), []byte(seedValid), 0o600)
	os.WriteFile(pp(b, "sub_b.yaml"), []byte(b64), 0o600)
	os.WriteFile(pp(b, "sub_c.yaml"), []byte(seedValid), 0o600)                // the core reports 0 nodes: not copied
	os.WriteFile(filepath.Join(b.sec, "sub_z.yaml"), []byte(seedValid), 0o600) // not a cache dir
	e.saveLKG(map[string]int{"sub_a": 2, "sub_b": 1, "sub_c": 0, "sub_z": 3, "../x": 1}, testSources)
	if got, _ := os.ReadFile(e.lkgFile("sub_a", testSources["sub_a"])); string(got) != seedValid {
		t.Fatalf("LKG not saved from proxy_provider:\n%s", s.text())
	}
	if got, _ := os.ReadFile(e.lkgFile("sub_b", testSources["sub_b"])); string(got) != b64 {
		t.Fatal("a base64 subscription the core runs on must be backed up")
	}
	for _, n := range []string{"sub_c", "sub_z", "x"} {
		if _, err := os.Stat(e.lkgFile(n, testSources[n])); err == nil {
			t.Fatalf("%s must not be backed up", n)
		}
	}
	if !strings.Contains(s.text(), "已备份 2 份已被内核验证的订阅缓存至 LKG 目录") {
		t.Fatalf("LKG log line:\n%s", s.text())
	}
	// restore: a missing and an empty cache come back; a non-empty one (any format) is the core's own
	os.Remove(pp(b, "sub_a.yaml"))
	os.WriteFile(pp(b, "sub_b.yaml"), nil, 0o600)
	os.WriteFile(e.lkgFile("sub_c", testSources["sub_c"]), []byte(seedValid), 0o600)
	os.WriteFile(pp(b, "sub_c.yaml"), []byte("proxies: []\n"), 0o600)
	e.restoreLKGIfBroken(testSources)
	if got, _ := os.ReadFile(pp(b, "sub_a.yaml")); string(got) != seedValid {
		t.Fatalf("LKG not restored into proxy_provider:\n%s", s.text())
	}
	if got, _ := os.ReadFile(pp(b, "sub_b.yaml")); string(got) != b64 {
		t.Fatal("an empty cache is restored")
	}
	if got, _ := os.ReadFile(pp(b, "sub_c.yaml")); string(got) != "proxies: []\n" {
		t.Fatal("a non-empty cache is never replaced")
	}
	if fi, _ := os.Stat(pp(b, "sub_a.yaml")); fi.Mode().Perm() != 0o600 {
		t.Fatal("restored cache must be 0600")
	}
	if _, err := os.Stat(filepath.Join(b.sec, "sub_a.yaml")); err == nil {
		t.Fatal("LKG restore must not write sec_providers/")
	}
	if strings.Contains(s.text(), seedNodePw) {
		t.Fatal("cache content leaked into the log")
	}
}

func TestPrecheckLinksProxyProviderCaches(t *testing.T) {
	b, e, _ := lkgBox(t)
	os.WriteFile(pp(b, "sub_a.yaml"), []byte(seedValid), 0o600)
	tmp := t.TempDir()
	e.fillPrecheckDir(tmp)
	// P2-5: the v4 config names ./proxy_provider/sub_<id>.yaml, so -t finds
	// the cache there.
	if tgt, err := os.Readlink(filepath.Join(tmp, "proxy_provider", "sub_a.yaml")); err != nil || tgt != pp(b, "sub_a.yaml") {
		t.Fatalf("precheck link: %q %v", tgt, err)
	}
	if _, err := os.Lstat(filepath.Join(tmp, "sec_providers")); err == nil {
		t.Fatal("precheck must not create sec_providers/")
	}
}
