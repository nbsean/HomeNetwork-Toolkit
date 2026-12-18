//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later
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
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

func TestPrecheckReleaseBeforeWaiting(t *testing.T) {
	for _, tc := range []struct {
		lowReads, releases, seconds int
		ok                          bool
	}{
		{0, 0, 0, true}, {1, 1, 0, true}, {3, 1, 6, true}, {100, 1, 135, false},
	} {
		reads, releases, seconds := 0, 0, 0
		e := Engine{Log: func(string) {}, Warn: func(string) {}, Sleep: func(_ context.Context, n int) { seconds += n }}
		ok := e.waitForHeadroom(context.Background(), func() bool { reads++; return reads <= tc.lowReads }, func() { releases++ })
		if ok != tc.ok || seconds != tc.seconds || releases != tc.releases {
			t.Fatalf("%+v: got %t %d %d", tc, ok, seconds, releases)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := Engine{}
	if e.waitForHeadroom(ctx, func() bool { return false }, func() { t.Fatal("released after cancellation") }) {
		t.Fatal("ignored cancellation")
	}
}

func TestPrecheckPressureCancellation(t *testing.T) {
	for _, tc := range []struct {
		a, s       string
		low, abort bool
	}{
		{"42000", "114000", false, false}, {"24500", "114500", true, false}, {"23000", "22192", true, true}, {"13000", "120000", true, false}, {"97000", "12000", false, false},
	} {
		low, abort := precheckPressure([]byte("MemAvailable: " + tc.a + " kB\nSwapFree: " + tc.s + " kB\nSwapTotal: 188412 kB"))
		if low != tc.low || abort != tc.abort {
			t.Fatal(tc)
		}
	}
	n := 0
	ctx, stop := watchPrecheck(context.Background(), func() error {
		n++
		if n > 1 {
			return memorySample{11000, 5, 188412}
		}
		return nil
	})
	defer stop()
	select {
	case <-ctx.Done():
		if !strings.Contains(pressureDetail(ctx), "11000 KiB") {
			t.Fatal("lost triggering sample")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pressure did not cancel child")
	}
}
func cacheFixture(t *testing.T) *Engine {
	t.Helper()
	root := t.TempDir()
	e := &Engine{Env: platform.CLIEnv{CoreBin: filepath.Join(root, "core"), OpenClashDir: root, ConfigDir: filepath.Join(root, "config"), RuleDir: filepath.Join(root, "rule_provider"), StagingDir: filepath.Join(root, "stage")}, v4: &v4State{}}
	for _, dir := range []string{e.providerDir(), e.Env.ConfigDir, e.Env.RuleDir, e.v4Staging()} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestReuseRequiresUnchangedFiles(t *testing.T) {
	e := cacheFixture(t)
	raw := []byte("    path: \"./rule_provider/a.mrs\"\n    path: \"./proxy_provider/sub_a.yaml\"\n")
	files := []string{e.Env.CoreBin, filepath.Join(e.Env.RuleDir, "a.mrs"), filepath.Join(e.providerDir(), "sub_a.yaml"), filepath.Join(e.Env.OpenClashDir, "geo.dat")}
	for _, p := range files {
		if err := os.WriteFile(p, []byte("ok"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	key := e.precheckKey(raw)
	if key == "" {
		t.Fatal("missing key")
	}
	for _, p := range files {
		os.WriteFile(p, []byte("no"), 0600)
		if e.precheckKey(raw) == key {
			t.Fatal("missed change")
		}
		os.Remove(p)
		if p != files[3] && e.precheckKey(raw) != "" {
			t.Fatal("missing dependency")
		}
		os.WriteFile(p, []byte("ok"), 0600)
	}
	cache := filepath.Join(e.v4Staging(), "precheck.sha256")
	os.WriteFile(cache, []byte(key), 0600)
	os.WriteFile(e.v4Target(), raw, 0600)
	if e.reusePrecheck(raw, key) {
		t.Fatal("not yet applied")
	}
	man := compiler.Manifest{SchemaVersion: 1, GenerationID: "g4-20261212T010101Z-abcdef01", ConfigSHA256: policy.SHA256Bytes(raw)}
	if err := compiler.MarkApplied(e.v4Staging(), compiler.Staged{Manifest: man}); err != nil {
		t.Fatal(err)
	}
	if !e.reusePrecheck(raw, key) {
		t.Fatal("no reuse")
	}
	os.WriteFile(e.v4Target(), []byte("changed"), 0600)
	if e.reusePrecheck(raw, key) {
		t.Fatal("changed target")
	}
	os.WriteFile(e.v4Target(), raw, 0600)
	old := time.Now().Add(-16 * time.Minute)
	os.Chtimes(cache, old, old)
	if e.reusePrecheck(raw, key) {
		t.Fatal("expired")
	}
}

func TestRuleRetention(t *testing.T) {
	e := cacheFixture(t)
	now := time.Now()
	rev := func(s string) string { return strings.Repeat(s, 40) }
	name := func(s, id string) string { return "hn-" + rev(s) + "-" + id + "_domain.mrs" }
	file := func(s, id string) string { return filepath.Join(e.Env.RuleDir, name(s, id)) }
	apply := func(s string, days int) {
		raw := ""
		for _, id := range []string{"google", "disney", "custom"} {
			raw += "    url: \"https://example.invalid/@" + rev(s) + "/geo/geosite/" + id + ".mrs\"\n    path: \"./rule_provider/" + name(s, id) + "\"\n"
			if err := os.WriteFile(file(s, id), []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		os.WriteFile(e.v4Target(), []byte(raw), 0600)
		e.v4.staged.Manifest.ConfigSHA256 = policy.SHA256Bytes([]byte(raw))
		e.retainRules(now.Add(time.Duration(days) * 24 * time.Hour))
	}
	apply("a", 0)
	apply("b", 1)
	apply("c", 2)
	if err := os.WriteFile(filepath.Join(e.Env.ConfigDir, "another.yaml"), []byte(name("a", "disney")), 0600); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(file("a", "untracked"), []byte("keep"), 0600)
	os.Remove(file("a", "custom"))
	if err := os.Symlink(file("a", "untracked"), file("a", "custom")); err != nil {
		t.Fatal(err)
	}
	apply("c", 8)
	if _, err := os.Stat(file("a", "google")); err != nil {
		t.Fatal("expired too soon")
	}
	apply("c", 10)
	if _, err := os.Stat(file("a", "google")); !os.IsNotExist(err) {
		t.Fatal("expired cache retained")
	}
	for _, p := range []string{file("b", "google"), file("c", "google"), file("a", "disney"), file("a", "custom"), file("a", "untracked")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatal("removed protected file")
		}
	}
	apply("b", 11)
	apply("b", 22)
	if _, err := os.Stat(file("c", "google")); err != nil {
		t.Fatal("rollback lost previous")
	}
}

func TestFlashWrites(t *testing.T) {
	e := cacheFixture(t)
	e.Env.SecDir = filepath.Join(e.Env.OpenClashDir, "sec")
	e.Log = func(string) {}
	src := filepath.Join(e.providerDir(), "sub_a.yaml")
	dst := e.lkgFile("sub_a", testSources["sub_a"])
	save := func(text string, n int) {
		if err := os.WriteFile(src, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		e.saveLKG(map[string]int{"sub_a": n}, testSources)
	}
	save("one", 1)
	old, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	save("one", 1)
	now, err := os.Stat(dst)
	if err != nil || !os.SameFile(old, now) {
		t.Fatal("identical rewritten")
	}
	save("two", 0)
	if !platform.MatchesPrivateFile(dst, []byte("one")) {
		t.Fatal("unverified backup")
	}
	save("two", 1)
	if !platform.MatchesPrivateFile(dst, []byte("two")) {
		t.Fatal("same size change ignored")
	}
	os.Chmod(dst, 0644)
	save("two", 1)
	if !platform.MatchesPrivateFile(dst, []byte("two")) {
		t.Fatal("mode not repaired")
	}
	os.Remove(dst)
	if err := os.Symlink(src, dst); err != nil {
		t.Fatal(err)
	}
	if platform.WritePrivateIfChanged(dst, []byte("two")) == nil {
		t.Fatal("followed symlink")
	}
}
func TestFlashDigest(t *testing.T) {
	ctx := runtime.WithCoreDigest(context.Background())
	p := filepath.Join(t.TempDir(), "core")
	check := func(s string) {
		got, err := runtime.CoreDigest(ctx, p)
		if err != nil || got != policy.SHA256Bytes([]byte(s)) {
			t.Fatal("stale core digest")
		}
	}
	os.WriteFile(p, []byte("aaa"), 0600)
	check("aaa")
	check("aaa")
	old, _ := os.Stat(p)
	time.Sleep(25 * time.Millisecond)
	os.WriteFile(p, []byte("bbb"), 0600)
	os.Chtimes(p, old.ModTime(), old.ModTime())
	check("bbb")
	os.WriteFile(p+".new", []byte("ccc"), 0600)
	os.Chtimes(p+".new", old.ModTime(), old.ModTime())
	os.Rename(p+".new", p)
	check("ccc")
	os.Remove(p)
	if _, err := runtime.CoreDigest(ctx, p); err == nil {
		t.Fatal("reused missing file")
	}
}
func TestFlashPending(t *testing.T) {
	d := compiler.StagingDir("/etc/openclash/sec_providers/.staging")
	if compiler.PendingDir(d) != "/var/run/homenet-v4" || compiler.PendingDir("/custom/v4") != "/custom/v4" {
		t.Fatal("staging layout")
	}
	e := cacheFixture(t)
	p := filepath.Join(e.v4Staging(), "source")
	data := []byte("a")
	os.WriteFile(p, data, 0600)
	s := compiler.Staged{Config: p, Manifest: compiler.Manifest{ConfigSHA256: policy.SHA256Bytes(data)}}
	if err := compiler.Promote(s, e.v4Target()); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(e.v4Target())
	if err := compiler.Promote(s, e.v4Target()); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(e.v4Target())
	if !os.SameFile(before, after) {
		t.Fatal("identical promoted again")
	}
	os.WriteFile(p, []byte("b"), 0600)
	if compiler.Promote(s, e.v4Target()) != compiler.ErrStale {
		t.Fatal("tampered source accepted")
	}
}

func TestColdProbeUsesHeavySlot(t *testing.T) {
	b := cacheFixture(t)
	b.EtcDir = t.TempDir()
	waits := 0
	b.Sleep = func(context.Context, int) { waits++ }
	held, err := platform.LockHeavy(b.EtcDir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if f, err := b.coreSlot(context.Background()); err != platform.ErrLocked || f != nil || waits != 8 {
		t.Fatal("cold probe overlapped an inspection or did not respect retry limit", err, waits)
	}
	held.Close()
	slot, err := b.coreSlot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	slot.Close()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if f, err := b.coreSlot(canceled); err != context.Canceled || f != nil {
		t.Fatal("canceled probe started")
	}
}

func TestPressureDetailsAndBoundaries(t *testing.T) {
	for _, tc := range []struct {
		info      string
		low, stop bool
	}{
		{"MemAvailable: 32768 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB", false, false},
		{"MemAvailable: 14336 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB", true, false},
		{"MemAvailable: 14335 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB", true, true},
		{"SwapFree: 1000 kB\nSwapTotal: 188412 kB\nMemAvailable: 32100 kB", true, true},
		{"MemAvailable: 35000 kB\nSwapFree: 2000 kB\nSwapTotal: 188412 kB", true, true},
		{"MemAvailable: 123 kB", false, false},
	} {
		low, stop := precheckPressure([]byte(tc.info))
		if low != tc.low || stop != tc.stop {
			t.Fatal(tc.info, low, stop)
		}
	}
	ctx, stop := watchPrecheck(context.Background(), func() error { return memorySample{5000, 10, 40000} })
	defer stop()
	if ctx.Err() == nil || !strings.Contains(pressureDetail(ctx), "10 / 40000 KiB") {
		t.Fatal("missed initial cancellation details")
	}
	if pressureDetail(context.Background()) != "" {
		t.Fatal("false pressure")
	}
}

func TestSukkaCacheIsolation(t *testing.T) {
	e := cacheFixture(t)
	path := filepath.Join(e.Env.RuleDir, "sk_download.txt")
	raw := []byte("    path: \"./rule_provider/sk_download.txt\"\n")
	tmp := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmp, "rule_provider"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.Env.CoreBin, []byte("core"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	key := e.precheckKey(raw)
	if key == "" || !copyRuleCaches(e.Env.RuleDir, tmp, raw) {
		t.Fatal("missing Sukka cache")
	}
	if err := os.WriteFile(path, []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(tmp, "rule_provider", "sk_download.txt"))
	if err != nil || string(b) != "first" || key == e.precheckKey(raw) {
		t.Fatal("stale or shared cache")
	}
}

func TestBusinessCacheRetention(t *testing.T) {
	e := cacheFixture(t)
	now := time.Now()
	dir := e.Env.RuleDir
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	apply := func(day int, names ...string) {
		var text string
		for _, name := range names {
			url := compiler.ManagedRuleURL(name)
			if url == "" {
				t.Fatal(name)
			}
			text += "    url: \"" + url + "\"\n    path: \"./rule_provider/" + name + "\"\n"
		}
		write(e.v4Target(), text)
		e.v4.staged.Manifest.ConfigSHA256 = policy.SHA256Bytes([]byte(text))
		e.retainRules(now.Add(time.Duration(day) * 24 * time.Hour))
	}
	for _, n := range []string{"sk_download.txt", "sk_reject.txt", "steam_cn.mrs", "openai_domain.mrs", "u-custom.txt", "sk_apple.txt"} {
		write(filepath.Join(dir, n), "fixture")
	}
	for _, n := range []string{"sk_fake.txt", "u-custom.txt", "../sk_download.txt", "other.mrs"} {
		if compiler.ManagedRuleURL(n) != "" {
			t.Fatal("unknown source", n)
		}
	}
	apply(0, "sk_download.txt", "sk_reject.txt", "steam_cn.mrs")
	apply(1, "openai_domain.mrs")
	apply(10, "openai_domain.mrs")
	if _, err := os.Stat(filepath.Join(dir, "sk_download.txt")); err != nil {
		t.Fatal("lost rollback cache")
	}
	apply(11, "openai_domain.mrs", "telegram_domain.mrs")
	write(filepath.Join(e.Env.ConfigDir, "other.yaml"), "path: ./rule_provider/sk_reject.txt")
	apply(17, "openai_domain.mrs", "telegram_domain.mrs")
	if _, err := os.Stat(filepath.Join(dir, "sk_download.txt")); err != nil {
		t.Fatal("grace period ignored")
	}
	apply(19, "openai_domain.mrs", "telegram_domain.mrs")
	for _, n := range []string{"sk_download.txt", "steam_cn.mrs"} {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Fatal("unused cache retained", n)
		}
	}
	for _, n := range []string{"openai_domain.mrs", "sk_reject.txt", "u-custom.txt", "sk_apple.txt"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Fatal("protected cache removed", n)
		}
	}
}
