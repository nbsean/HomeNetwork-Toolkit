//go:build linux

package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// FW2 F1: v3 -> v4 provider cache seed and the v4 LKG path. Synthetic
// values only (.invalid hosts, fake token canaries).

const (
	seedToken   = "FAKE-TOKEN-CANARY-7f3a"
	seedURLv    = "https://sub.example.invalid/api/v1/client/subscribe?token=" + seedToken
	seedOtherV  = "https://other.example.invalid/sub?token=FAKE-OTHER-CANARY-11"
	seedNodePw  = "SynthNodePw-CANARY-55"
	seedValid   = "proxies:\n  - name: \"HK 01\"\n    type: ss\n    server: 203.0.113.7\n    port: 443\n    password: \"" + seedNodePw + "\"\n  - {name: \"JP 02\", type: ss, server: 203.0.113.8, port: 443}\n"
	seedValidV4 = "proxies:\n  - name: \"EXISTING\"\n    type: ss\n    server: 203.0.113.9\n    port: 443\n"
)

// seedBox is a v4 box whose vault holds sub_url = vaultURL and whose v3
// secrets.yaml lists primary (+ backup bak1) URLs.
func seedBox(t *testing.T, vaultURL, primary, backup string) *v4box {
	t.Helper()
	b := newV4Box(t)
	os.MkdirAll(b.etc, 0o700)
	st, err := vault.Load(b.etc)
	if err != nil {
		t.Fatal(err)
	}
	st.Put("sub_url", vault.Cred{Type: vault.TypeURL, Value: vaultURL}, "2026-01-01T00:00:00Z")
	st.Put("node_hk", vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"protocol": "anytls", "server": "203.0.113.9",
		"port": "443", "password": "SynthPw-v4-canary"}}, "2026-01-01T00:00:00Z")
	if err := vault.Save(b.etc, st); err != nil {
		t.Fatal(err)
	}
	writeV4(t, b.etc, v4Doc(false), 1)
	sec := "controller_secret: \"SynthCtrlSecret123456\"\nsubscriptions:\n  primary: \"" + primary + "\"\n"
	if backup != "" {
		sec += "  backups:\n    - name: \"bak1\"\n      url: \"" + backup + "\"\n"
	}
	os.WriteFile(b.secrets, []byte(sec), 0o600)
	os.MkdirAll(filepath.Join(b.oc, "proxy_provider"), 0o700)
	return b
}

func (b *v4box) pp(name string) string { return filepath.Join(b.oc, "proxy_provider", name) }

// seedEngine is an engine bound to the v4 mode (as after preflight).
func (b *v4box) seedEngine(t *testing.T) (*Engine, *sink) {
	t.Helper()
	e, s := b.engine(true)
	md := compiler.DetectMode(b.etc)
	if !md.V4() {
		t.Fatalf("mode %s", md.Kind)
	}
	e.v4 = &v4State{mode: md}
	return e, s
}

func noCanary(t *testing.T, text string) {
	t.Helper()
	for _, c := range []string{seedToken, "sub.example.invalid", "other.example.invalid", "FAKE-OTHER-CANARY", seedNodePw, "203.0.113.7"} {
		if strings.Contains(text, c) {
			t.Fatalf("log leaked %q:\n%s", c, text)
		}
	}
}

func warnCount(text string) int { return strings.Count(text, "[homenet][WARN] ") }

func TestV4SeedFromV3PrimaryCache(t *testing.T) {
	b := seedBox(t, seedURLv, "  "+seedURLv+"  ", "")
	os.WriteFile(b.pp("airport_primary.yaml"), []byte(seedValid), 0o644)
	e, s := b.seedEngine(t)
	e.seedV4Caches()
	got, err := os.ReadFile(b.pp("sub_a.yaml"))
	if err != nil || string(got) != seedValid {
		t.Fatalf("seed missing or different: %v\n%s", err, s.text())
	}
	if fi, _ := os.Stat(b.pp("sub_a.yaml")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("seed mode %o", fi.Mode().Perm())
	}
	if !strings.Contains(s.text(), "sub_a <- airport_primary.yaml（2 个节点") || warnCount(s.text()) != 0 {
		t.Fatalf("seed log:\n%s", s.text())
	}
	if _, err := os.Stat(filepath.Join(b.sec, "sub_a.yaml")); err == nil {
		t.Fatal("seed must target proxy_provider/ only")
	}
	noCanary(t, s.text())
}

func TestV4SeedBackupFromSecProvidersFallback(t *testing.T) {
	b := seedBox(t, seedURLv, seedOtherV, seedURLv)
	os.WriteFile(b.pp("airport_bak1.yaml"), []byte("<!DOCTYPE html><html>403</html>\n"), 0o600)
	os.WriteFile(filepath.Join(b.sec, "airport_bak1.yaml"), []byte(seedValid), 0o600)
	os.WriteFile(b.pp("airport_primary.yaml"), []byte(seedValidV4), 0o600) // other URL: never used
	e, s := b.seedEngine(t)
	e.seedV4Caches()
	if got, _ := os.ReadFile(b.pp("sub_a.yaml")); string(got) != seedValid {
		t.Fatalf("backup fallback seed wrong:\n%s", s.text())
	}
	noCanary(t, s.text())
}

func TestV4SeedURLMismatchNoSeed(t *testing.T) {
	for name, v3 := range map[string]string{
		"other":   seedOtherV,
		"case":    strings.Replace(seedURLv, "subscribe", "Subscribe", 1),
		"percent": strings.Replace(seedURLv, "api", "%61pi", 1),
	} {
		b := seedBox(t, seedURLv, v3, "")
		os.WriteFile(b.pp("airport_primary.yaml"), []byte(seedValid), 0o600)
		e, s := b.seedEngine(t)
		e.seedV4Caches()
		if _, err := os.Stat(b.pp("sub_a.yaml")); err == nil {
			t.Fatalf("%s: mismatched URL must not seed", name)
		}
		if warnCount(s.text()) != 1 || !strings.Contains(s.text(), "sub_a（原因: no_v3_url_match, 候选: 0）") {
			t.Fatalf("%s: want one warning:\n%s", name, s.text())
		}
		noCanary(t, s.text())
	}
}

func TestV4SeedRejectsInvalidCaches(t *testing.T) {
	for want, body := range map[string]string{
		"cache_html":       "<html><body>403 Forbidden</body></html>\n",
		"cache_empty":      "",
		"cache_no_proxies": "proxy-groups:\n  - name: x\n",
		"cache_zero_nodes": "proxies: []\n",
		"cache_unparsable": "proxies:\n  - name: [\n",
	} {
		b := seedBox(t, seedURLv, seedURLv, "")
		os.WriteFile(b.pp("airport_primary.yaml"), []byte(body), 0o600)
		e, s := b.seedEngine(t)
		e.seedV4Caches()
		if _, err := os.Stat(b.pp("sub_a.yaml")); err == nil {
			t.Fatalf("%s: invalid cache was seeded", want)
		}
		if warnCount(s.text()) != 1 || !strings.Contains(s.text(), "原因: "+want+",") {
			t.Fatalf("%s: want exactly one warning with the reason:\n%s", want, s.text())
		}
		noCanary(t, s.text())
	}
	if n, why := seedNodes([]byte("proxies:\n  - {type: ss}\n  - name: \"\"\n")); n != 0 || why != "cache_zero_nodes" {
		t.Fatalf("nameless entries: %d %s", n, why)
	}
}

// P2-1: the seed keeps the source atime/mtime, so mihomo still sees the v3
// cache age and refetches a stale one at start.
func TestV4SeedKeepsSourceTimes(t *testing.T) {
	b := seedBox(t, seedURLv, seedURLv, "")
	src := b.pp("airport_primary.yaml")
	os.WriteFile(src, []byte(seedValid), 0o600)
	mt := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	at := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(src, at, mt); err != nil {
		t.Fatal(err)
	}
	e, s := b.seedEngine(t)
	e.seedV4Caches()
	fi, err := os.Stat(b.pp("sub_a.yaml"))
	if err != nil || !fi.ModTime().Equal(mt) || !platform.AccessTime(fi).Equal(at) || warnCount(s.text()) != 0 {
		t.Fatalf("seed times not copied: %v %v\n%s", err, fi, s.text())
	}
	noCanary(t, s.text())
}

// P2-3: the remaining reason codes, each one warning with the exact code.
func TestV4SeedSourceAndTargetFailureReasons(t *testing.T) {
	for _, c := range []struct {
		want  string
		setup func(b *v4box)
	}{
		{"cache_unreadable", func(b *v4box) {
			real := filepath.Join(b.root, "real.yaml")
			os.WriteFile(real, []byte(seedValid), 0o600)
			os.Symlink(real, b.pp("airport_primary.yaml"))
		}},
		{"cache_too_large", func(b *v4box) {
			big := seedValid + "#" + strings.Repeat("x", maxSeedBytes) + "\n"
			os.WriteFile(b.pp("airport_primary.yaml"), []byte(big), 0o600)
		}},
		{"target_not_regular", func(b *v4box) {
			os.WriteFile(b.pp("airport_primary.yaml"), []byte(seedValid), 0o600)
			os.Mkdir(b.pp("sub_a.yaml"), 0o700)
		}},
		{"v3_secrets_unavailable", func(b *v4box) {
			os.WriteFile(b.pp("airport_primary.yaml"), []byte(seedValid), 0o600)
			os.Remove(b.secrets)
		}},
	} {
		t.Run(c.want, func(t *testing.T) {
			b := seedBox(t, seedURLv, seedURLv, "")
			c.setup(b)
			e, s := b.seedEngine(t)
			e.seedV4Caches()
			if fi, err := os.Lstat(b.pp("sub_a.yaml")); err == nil && fi.Mode().IsRegular() {
				t.Fatal("rejected source was seeded")
			}
			if warnCount(s.text()) != 1 || !strings.Contains(s.text(), "sub_a（原因: "+c.want+",") {
				t.Fatalf("want exactly one %s warning:\n%s", c.want, s.text())
			}
			noCanary(t, s.text())
		})
	}
}

func TestV4SeedNeverOverwritesValidTarget(t *testing.T) {
	b := seedBox(t, seedURLv, seedURLv, "")
	os.WriteFile(b.pp("airport_primary.yaml"), []byte(seedValid), 0o600)
	os.WriteFile(b.pp("sub_a.yaml"), []byte(seedValidV4), 0o600)
	e, s := b.seedEngine(t)
	e.seedV4Caches()
	if got, _ := os.ReadFile(b.pp("sub_a.yaml")); string(got) != seedValidV4 || s.text() != "" {
		t.Fatalf("valid target overwritten or noisy:\n%s", s.text())
	}
	// A broken target is replaced.
	os.WriteFile(b.pp("sub_a.yaml"), []byte("<html>"), 0o600)
	e.seedV4Caches()
	if got, _ := os.ReadFile(b.pp("sub_a.yaml")); string(got) != seedValid {
		t.Fatal("broken target must be re-seeded")
	}
}

func TestV4SeedFailureApplyContinuesOneWarning(t *testing.T) {
	b := seedBox(t, seedURLv, seedURLv, "")
	os.WriteFile(b.pp("airport_primary.yaml"), []byte("<!doctype html>\n"), 0o600)
	gen := b.sync(t)
	e, s := b.engine(true)
	e.GenerationID = gen
	if code := e.Apply(context.Background()); code != 0 {
		t.Fatalf("apply must continue after a failed seed: %d\n%s", code, s.text())
	}
	e.Close()
	if strings.Count(s.text(), "v4 订阅缓存种子未生效") != 1 {
		t.Fatalf("want exactly one seed warning:\n%s", s.text())
	}
	noCanary(t, s.text())
}

func TestV4ApplySeedsBeforeStart(t *testing.T) {
	b := seedBox(t, seedURLv, seedURLv, "")
	os.WriteFile(b.pp("airport_primary.yaml"), []byte(seedValid), 0o600)
	// The init stub records whether the seed exists when start runs.
	mark := filepath.Join(b.root, "seen")
	b.setInit("[ \"$1\" = start ] && [ -s '" + b.pp("sub_a.yaml") + "' ] && : > '" + mark + "'\nexit 0")
	gen := b.sync(t)
	e, s := b.engine(true)
	e.GenerationID = gen
	if code := e.Apply(context.Background()); code != 0 {
		t.Fatalf("apply: %d\n%s", code, s.text())
	}
	e.Close()
	if _, err := os.Stat(mark); err != nil {
		t.Fatalf("seed must exist before openclash start:\n%s", s.text())
	}
	noCanary(t, s.text())
}

func TestV4LKGUsesProxyProvider(t *testing.T) {
	b := seedBox(t, seedURLv, seedURLv, "")
	e, s := b.seedEngine(t)
	os.WriteFile(b.pp("sub_a.yaml"), []byte(seedValid), 0o600)
	os.WriteFile(filepath.Join(b.sec, "sub_z.yaml"), []byte(seedValid), 0o600) // not a v4 cache dir
	e.saveLKG()
	lkg := filepath.Join(b.sec, ".lkg")
	if got, _ := os.ReadFile(filepath.Join(lkg, "sub_a.yaml")); string(got) != seedValid {
		t.Fatalf("v4 LKG not saved from proxy_provider:\n%s", s.text())
	}
	if _, err := os.Stat(filepath.Join(lkg, "sub_z.yaml")); err == nil {
		t.Fatal("v4 LKG must not read sec_providers/")
	}
	os.Remove(b.pp("sub_a.yaml"))
	e.restoreLKGIfBroken()
	if got, _ := os.ReadFile(b.pp("sub_a.yaml")); string(got) != seedValid {
		t.Fatalf("v4 LKG not restored into proxy_provider:\n%s", s.text())
	}
	if fi, _ := os.Stat(b.pp("sub_a.yaml")); fi.Mode().Perm() != 0o600 {
		t.Fatal("restored cache must be 0600")
	}
	if _, err := os.Stat(filepath.Join(b.sec, "sub_a.yaml")); err == nil {
		t.Fatal("v4 LKG restore must not write sec_providers/")
	}
}

func TestV3LKGPathsUnchanged(t *testing.T) {
	b := newBox(t)
	e, _ := b.engine(true)
	pp := filepath.Join(b.oc, "proxy_provider")
	os.MkdirAll(pp, 0o700)
	os.WriteFile(filepath.Join(b.sec, "airport_primary.yaml"), []byte(seedValid), 0o600)
	os.WriteFile(filepath.Join(pp, "airport_bak1.yaml"), []byte(seedValid), 0o600)
	e.saveLKG()
	for _, n := range []string{"airport_primary.yaml", "airport_bak1.yaml"} {
		if !isFile(filepath.Join(b.sec, ".lkg", n)) {
			t.Fatalf("v3 LKG must save %s from both dirs", n)
		}
	}
	os.WriteFile(filepath.Join(pp, "airport_bak1.yaml"), []byte("<html>"), 0o600)
	e.restoreLKGIfBroken()
	if got, _ := os.ReadFile(filepath.Join(b.sec, "airport_bak1.yaml")); string(got) != seedValid {
		t.Fatal("v3 restore target is SecDir")
	}
	if got, _ := os.ReadFile(filepath.Join(pp, "airport_bak1.yaml")); string(got) != seedValid {
		t.Fatal("v3 legacy proxy_provider repair unchanged")
	}
	if _, err := os.Stat(filepath.Join(pp, "airport_primary.yaml")); err == nil {
		t.Fatal("v3 must not create proxy_provider copies")
	}
}

func TestV4PrecheckLinksProxyProviderCaches(t *testing.T) {
	b := seedBox(t, seedURLv, seedURLv, "")
	os.WriteFile(b.pp("sub_a.yaml"), []byte(seedValid), 0o600)
	e, _ := b.seedEngine(t)
	tmp := t.TempDir()
	e.fillPrecheckDir(tmp, "", "")
	// P2-5: the v4 config names ./proxy_provider/sub_<id>.yaml, so -t finds
	// the cache there; nothing is linked under sec_providers/ any more.
	if tgt, err := os.Readlink(filepath.Join(tmp, "proxy_provider", "sub_a.yaml")); err != nil || tgt != b.pp("sub_a.yaml") {
		t.Fatalf("v4 precheck link: %q %v", tgt, err)
	}
	if _, err := os.Lstat(filepath.Join(tmp, "sec_providers", "sub_a.yaml")); err == nil {
		t.Fatal("v4 precheck must not link sub_* under sec_providers/")
	}
	e.v4 = nil
	os.WriteFile(filepath.Join(b.sec, "airport_primary.yaml"), []byte(seedValid), 0o600)
	tmp3 := t.TempDir()
	e.fillPrecheckDir(tmp3, "", "")
	if tgt, _ := os.Readlink(filepath.Join(tmp3, "sec_providers", "airport_primary.yaml")); tgt != filepath.Join(b.sec, "airport_primary.yaml") {
		t.Fatal("v3 precheck link source must stay SecDir")
	}
}
