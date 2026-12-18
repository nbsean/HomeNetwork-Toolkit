//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// v1.6.0 PR H: a second v4 apply that changes only owned sections is a
// controller hot reload: no OpenClash stop/start (so no dnsmasq restart),
// the same core PID, the running copy rewritten; on failure the previous
// running copy is PUT back; if that fails it is RESTORE_FAILED and still no
// restart is attempted. Restart-class applies on a window-gated router are
// refused without the confirmation.

type ctlRec struct {
	calls []string
	putOK bool // first PUT result
	revOK bool // revert PUT result
	ver   string
	puts  int
	rules string
	subs  string // v2.4.0: /providers/proxies body
}

func (c *ctlRec) call(method, path, data string) string {
	c.calls = append(c.calls, method+" "+path)
	switch {
	case method == "PUT":
		c.puts++
		if (c.puts == 1 && c.putOK) || (c.puts > 1 && c.revOK) {
			return "\n204"
		}
		return "\n500"
	case path == "/version":
		return "{}\n" + c.ver
	case path == "/providers/rules":
		return c.rules + "\n200"
	case path == "/providers/proxies" && c.subs != "":
		return c.subs + "\n200"
	}
	return "\n404"
}

// hotBox: first apply (restart class), then a running copy where the core
// "runs", then a second intent that changes only owned sections.
func hotBox(t *testing.T) (*v4box, string, string) {
	t.Helper()
	b := newV4Box(t)
	// stateful uci: get returns what set stored (like real uci after commit)
	st := filepath.Join(b.root, "uci.state")
	writeExec(t, filepath.Join(b.bin, "uci"), "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+b.uciLog+"'\nst='"+st+"'\n"+
		"case \"$1\" in\n  -q) [ \"$2\" = get ] && { v=$(grep -F \"$3=\" \"$st\" 2>/dev/null | tail -n 1); [ -n \"$v\" ] && { echo \"${v#*=}\"; exit 0; }; exit 1; };;\n"+
		"  set) echo \"$2\" >> \"$st\";;\nesac\nexit 0\n")
	writeV4(t, b.etc, v4Doc(true), 1)
	gen := b.sync(t)
	e, s := b.engine(true)
	e.GenerationID = gen
	if code := e.Apply(context.Background()); code != 0 {
		t.Fatalf("first apply: %d\n%s", code, s.text())
	}
	e.Close()
	// the running copy OpenClash would have produced
	run := filepath.Join(b.oc, compiler.ConfigName)
	src, _ := os.ReadFile(b.v4Target())
	os.WriteFile(run, append(src, []byte("secret: run-secret\n")...), 0o600)
	d := v4Doc(true)
	d["custom_rules"] = []any{map[string]any{"type": "DOMAIN-SUFFIX", "value": "hot.example", "target": "DIRECT"}}
	writeV4(t, b.etc, d, 2)
	return b, b.sync(t), run
}

func hotEngine(b *v4box, run string, c *ctlRec) (*Engine, *sink) {
	e, s := b.engine(true)
	e.SettleSample = func(context.Context) (runtime.CoreIdentity, string) {
		return runtime.CoreIdentity{PID: "4242", Ticks: "1", Cfg: run}, ""
	}
	prev, _ := os.ReadFile(run)
	c.rules = mockRules(prev)
	e.Ctl = c.call
	e.networkProbe = func(context.Context, string, string) bool { return true }
	return e, s
}

func mockRules(raw []byte) string {
	p := map[string]any{}
	for _, k := range ruleNames(raw) {
		p[k] = map[string]int{"ruleCount": 1}
	}
	out, _ := json.Marshal(map[string]any{"providers": p})
	return string(out)
}

func TestRuleIdentityAndCount(t *testing.T) {
	names := []string{"one"}
	if !rulesLoaded(names, `{"providers":{"one":{"ruleCount":1},"extra":{"ruleCount":2}}}`) {
		t.Fatal("extra")
	}
	for _, bad := range []string{"", "{}", `{"providers":{"other":{"ruleCount":1}}}`, `{"providers":{"one":{"ruleCount":0}}}`} {
		if rulesLoaded(names, bad) {
			t.Fatal(bad)
		}
	}
}

func TestPrivateRuleCache(t *testing.T) {
	src, tmp := t.TempDir(), t.TempDir()
	os.Mkdir(filepath.Join(tmp, "rule_provider"), 0700)
	original := filepath.Join(src, "one.mrs")
	os.WriteFile(original, []byte("old"), 0600)
	if !copyRuleCaches(src, tmp, []byte(`path: "./rule_provider/one.mrs"`)) {
		t.Fatal("copy")
	}
	dst := filepath.Join(tmp, "rule_provider", "one.mrs")
	if b, _ := os.ReadFile(dst); string(b) != "old" {
		t.Fatal("missing")
	}
	os.WriteFile(dst, []byte("bad"), 0600)
	if b, _ := os.ReadFile(original); string(b) != "old" {
		t.Fatal("modified")
	}
	if !lowPrecheckMemory([]byte("MemAvailable: 18000 kB\nSwapTotal: 190000 kB\nSwapFree: 1200 kB")) || lowPrecheckMemory(nil) {
		t.Fatal("memory")
	}
}

func initCalls(b *v4box) string { l, _ := os.ReadFile(b.initLog); return string(l) }

func TestHotPostcheckRejectsWrongProviders(t *testing.T) {
	for _, restoreOK := range []bool{true, false} {
		b, gen, run := hotBox(t)
		c := &ctlRec{putOK: true, revOK: true, ver: "200"}
		e, s := hotEngine(b, run, c)
		e.GenerationID = gen
		e.Ctl = func(method, path, data string) string {
			if path == "/providers/rules" && (c.puts == 1 || !restoreOK) {
				return strings.Replace(c.rules, "\":{\"ruleCount\"", "-missing\":{\"ruleCount\"", 1) + "\n200"
			}
			return c.call(method, path, data)
		}
		code := e.Apply(context.Background())
		e.Close()
		if c.puts != 2 || (restoreOK && code != ExitRestored) || (!restoreOK && code != ExitRestoreF) {
			t.Fatalf("restore %v: %d %s", restoreOK, code, s.text())
		}
	}
}

func TestHotReloadSuccessNoRestart(t *testing.T) {
	b, gen, run := hotBox(t)
	old, err := compiler.Applied(compiler.StagingDir(b.staging))
	if err != nil {
		t.Fatal(err)
	}
	last := filepath.Join(b.bdir, "last")
	prev := markerRef(last)
	before := initCalls(b)
	c := &ctlRec{putOK: true, revOK: true, ver: "200"}

	e, s := hotEngine(b, run, c)
	e.GenerationID = gen
	e.Verify = func(context.Context, string, runtime.CoreIdentity) bool { return true }
	// provider identities of the overlay text
	nextGen, _ := os.ReadFile(filepath.Join(compiler.StagingDir(b.staging), "generations", gen, compiler.ConfigName))
	c.rules = mockRules(nextGen)
	code := e.Apply(context.Background())
	e.Close()
	if code != ExitOK {
		t.Fatalf("hot apply: %d\n%s", code, s.text())
	}
	if initCalls(b) != before {
		t.Fatalf("hot reload must not run the OpenClash init script:\n%s", initCalls(b))
	}
	got, _ := os.ReadFile(run)
	if !strings.Contains(string(got), "hot.example") || !strings.Contains(string(got), "secret: run-secret\n") {
		t.Fatal("running copy not overlaid (or injected key lost)")
	}
	if a, err := compiler.Applied(compiler.StagingDir(b.staging)); err != nil || a.GenerationID != gen {
		t.Fatalf("generation not committed: %v", err)
	}
	if !strings.Contains(s.text(), "热重载完成") || c.puts != 1 {
		t.Fatalf("calls %v\n%s", c.calls, s.text())
	}
	if next := markerRef(last); next == "" || next == prev {
		t.Fatal("stale rollback snapshot")
	}
	dir := compiler.StagingDir(b.staging)
	if compiler.RestoreAppliedRecord(dir, b.v4Target(), filepath.Join(b.bdir, markerRef(last))+".applied.json") == nil {
		t.Fatal("record from a different config accepted")
	}
	r, log := b.engine(true)
	defer r.Close()
	if r.Rollback(context.Background(), "") != ExitOK {
		t.Fatal(log.text())
	}
	if a, err := compiler.Applied(compiler.StagingDir(b.staging)); err != nil || a.GenerationID != old.GenerationID {
		t.Fatal("wrong restored generation")
	}
	if src, err := os.ReadFile(b.v4Target()); err != nil || strings.Contains(string(src), "hot.example") {
		t.Fatal("wrong restored source")
	}
}

// v2.4.0: after a hot reload the LKG copy follows what the core reports: a
// provider with nodes is copied (any format), one with 0 nodes is not.
func TestHotReloadRefreshesLKGFromTheCore(t *testing.T) {
	b, gen, run := hotBox(t)
	pdir := filepath.Join(b.oc, "proxy_provider")
	os.MkdirAll(pdir, 0o700)
	os.WriteFile(filepath.Join(pdir, "sub_a.yaml"), []byte("dHJvamFuOi8vcEAyMDMuMC4xMTMuOTo0NDMjSEsK\n"), 0o600)
	os.WriteFile(filepath.Join(pdir, "sub_b.yaml"), []byte("proxies: []\n"), 0o600)
	c := &ctlRec{putOK: true, revOK: true, ver: "200",
		subs: `{"providers":{"sub_a":{"vehicleType":"HTTP","proxies":[{"name":"x","alive":true}]},"sub_b":{"vehicleType":"HTTP","proxies":[]},"default":{"proxies":[]}}}`}
	e, s := hotEngine(b, run, c)
	e.GenerationID = gen
	e.Verify = func(context.Context, string, runtime.CoreIdentity) bool { return true }
	nextGen, _ := os.ReadFile(filepath.Join(compiler.StagingDir(b.staging), "generations", gen, compiler.ConfigName))
	c.rules = mockRules(nextGen)
	code := e.Apply(context.Background())
	e.Close()
	if code != ExitOK {
		t.Fatalf("hot apply: %d\n%s", code, s.text())
	}
	key := subscriptionSources(nextGen)["sub_a"]
	if got, _ := os.ReadFile(e.lkgFile("sub_a", key)); key == "" || !strings.HasPrefix(string(got), "dHJvamFu") {
		t.Fatalf("the cache the core runs on must be backed up\n%s", s.text())
	}
	if _, err := os.Stat(e.lkgFile("sub_b", key)); err == nil {
		t.Fatal("a provider with 0 nodes must not be backed up")
	}
}

func TestHotReloadPersistenceWarnings(t *testing.T) {
	for _, which := range []string{"running", "published", "marker", "cleanup"} {
		t.Run(which, func(t *testing.T) {
			b, gen, run := hotBox(t)
			c := &ctlRec{putOK: true, revOK: true, ver: "200"}
			e, _ := hotEngine(b, run, c)
			defer e.Close()
			e.GenerationID = gen
			dir := e.v4Staging()
			pending := compiler.PendingDir(dir)
			next, err := os.ReadFile(filepath.Join(pending, "generations", gen, compiler.ConfigName))
			if err != nil {
				t.Fatal(err)
			}
			c.rules = mockRules(next)
			prev := markerRef(e.backup("last"))
			injected := false
			e.networkProbe = func(context.Context, string, string) bool {
				if injected {
					return true
				}
				injected = true
				// Simulate an unwritable target after the controller accepted the change.
				file := map[string]string{"running": run, "published": b.v4Target(), "marker": filepath.Join(dir, "applied.json"), "cleanup": filepath.Join(pending, "active.json")}[which]
				if err := os.Rename(file, file+".held"); err != nil {
					t.Fatal(err)
				}
				if which == "cleanup" {
					if err := os.WriteFile(file, []byte("busy"), 0600); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Mkdir(file, 0700); err != nil {
					t.Fatal(err)
				}
				return true
			}
			want := which
			if want == "running" || want == "published" {
				want = "write"
			}
			if rc := e.Apply(context.Background()); rc != ExitOK || e.PersistenceIssue != want || c.puts != 1 {
				t.Fatalf("rc=%d issue=%q puts=%d", rc, e.PersistenceIssue, c.puts)
			}
			if e.hasMarker("pending") || want == "write" && markerRef(e.backup("last")) != prev {
				t.Fatal("writeback failure lost the previous rollback point or blocked retry")
			}
			if which == "cleanup" {
				if m, err := compiler.Applied(dir); err != nil || m.GenerationID != gen {
					t.Fatal("lost applied record")
				}
			} else if m, err := compiler.Active(dir); err != nil || m.GenerationID != gen {
				t.Fatal("lost retry generation")
			}
		})
	}
}

func TestHotRollbackPointWarning(t *testing.T) {
	b, gen, run := hotBox(t)
	c := &ctlRec{putOK: true, revOK: true, ver: "200"}
	e, s := hotEngine(b, run, c)
	e.GenerationID = gen
	before := initCalls(b)
	last := e.backup("last")
	prev := markerRef(last)
	moved := false
	e.networkProbe = func(context.Context, string, string) bool {
		if !moved {
			if err := os.Rename(last, last+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(last, 0700); err != nil {
				t.Fatal(err)
			}
			moved = true
		}
		return true
	}
	rc := e.Apply(context.Background())
	e.Close()
	next := markerRef(e.backup("pending"))
	if rc != ExitOK || e.RollbackIssue != "snapshot" || next == "" || next == prev || initCalls(b) != before || c.puts != 1 {
		t.Fatalf("result=%d warning=%q reloads=%d %s", rc, e.RollbackIssue, c.puts, s.text())
	}
	if err := os.Remove(last); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(last+".old", last); err != nil {
		t.Fatal(err)
	}
	r, log := b.engine(true)
	defer r.Close()
	snap, _, done := r.selectImplicit(true)
	if done || filepath.Base(snap) != next {
		t.Fatalf("stale default rollback point: %s", log.text())
	}
	if r.Rollback(context.Background(), "") != ExitOK || r.hasMarker("pending") || markerRef(last) != prev {
		t.Fatal(log.text())
	}
}

func TestHotReloadRevertAndRestoreFailedNeverRestarts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		revOK  bool
		code   int
		reason string
	}{{"reverted", true, ExitRestored, ReasonHotReverted}, {"revert failed", false, ExitRestoreF, ReasonHotRevertFailed}} {
		b, gen, run := hotBox(t)
		before := initCalls(b)
		prev, _ := os.ReadFile(run)
		last := filepath.Join(b.bdir, "last")
		old := markerRef(last)
		c := &ctlRec{putOK: false, revOK: tc.revOK, ver: "200"}
		e, s := hotEngine(b, run, c)
		e.GenerationID = gen
		code := e.Apply(context.Background())
		e.Close()
		if old != markerRef(last) {
			t.Fatal("failed reload changed rollback target")
		}
		if e.hasMarker("pending") == tc.revOK {
			t.Fatal("keep the rollback point only if recovery failed")
		}
		if code != tc.code || e.RecoveryReason != tc.reason {
			t.Fatalf("%s: code=%d reason=%q\n%s", tc.name, code, e.RecoveryReason, s.text())
		}
		if initCalls(b) != before {
			t.Fatalf("%s: a failed hot reload must never restart OpenClash", tc.name)
		}
		if now, _ := os.ReadFile(run); string(now) != string(prev) {
			t.Fatalf("%s: running copy must stay the previous one", tc.name)
		}
		if _, err := os.Stat(run + ".homenet-new"); err == nil {
			t.Fatalf("%s: temp overlay left behind", tc.name)
		}
	}
}

func TestRestartClassNeedsWindowOnGatedRouter(t *testing.T) {
	b := newV4Box(t)
	writeV4(t, b.etc, v4Doc(true), 1)
	os.WriteFile(filepath.Join(b.etc, "require-window"), []byte("1\n"), 0o600)
	gen := b.sync(t)
	before := initCalls(b)
	e, s := b.engine(true)
	e.GenerationID = gen
	if code := e.Apply(context.Background()); code != ExitErr || e.RecoveryReason != ReasonWindowRequired {
		t.Fatalf("want window refusal: %d %q\n%s", code, e.RecoveryReason, s.text())
	}
	e.Close()
	if initCalls(b) != before {
		t.Fatal("refusal must not touch OpenClash")
	}
	e, s = b.engine(true)
	e.GenerationID, e.WindowConfirmed = gen, true
	if code := e.Apply(context.Background()); code != ExitOK {
		t.Fatalf("confirmed window apply: %d\n%s", code, s.text())
	}
	e.Close()
}

func TestIdenticalHotReloadStillChecksAndReverts(t *testing.T) {
	b, gen, run := hotBox(t)
	for i := 0; i < 3; i++ {
		if i > 0 {
			gen = b.sync(t)
		}
		last := filepath.Join(b.bdir, "last")
		prev := markerRef(last)
		before, _ := os.Stat(run)
		c := &ctlRec{putOK: true, revOK: true, ver: "200"}
		e, s := hotEngine(b, run, c)
		e.GenerationID = gen
		e.Ctl = func(method, path, data string) string {
			if i > 0 && method == "PUT" && strings.Contains(data, ".homenet-new") {
				t.Fatal("unexpected overlay")
			}
			if i == 2 && path == "/providers/rules" && c.puts == 1 {
				return "{}\n200"
			}
			return c.call(method, path, data)
		}
		code := e.Apply(context.Background())
		e.Close()
		if i == 2 {
			if code != ExitRestored || c.puts != 2 {
				t.Fatalf("rollback %d %d", code, c.puts)
			}
		} else if code != ExitOK || c.puts != 1 {
			t.Fatalf("apply %d %d %s", code, c.puts, s.text())
		}
		if i > 0 && prev != markerRef(last) {
			t.Fatal("identical reload replaced rollback target")
		}
		after, err := os.Stat(run)
		if err != nil || i > 0 && !os.SameFile(before, after) {
			t.Fatal("running file replaced")
		}
	}
}

func TestRecoveryUsesAppliedPoolsAndOnlyOnce(t *testing.T) {
	b, gen, run := hotBox(t)
	c := &ctlRec{putOK: false, revOK: true, ver: "200"}
	e, s := hotEngine(b, run, c)
	defer e.Close()
	e.GenerationID = gen
	calls := map[string]int{}
	e.Ctl = func(method, path, data string) string {
		if strings.HasPrefix(path, "/proxies/") {
			if method != "GET" || data != "" || strings.Contains(path, "REJECT") {
				t.Fatal(method, path)
			}
			if strings.Contains(path, "/delay?") {
				calls[path]++
				return "{\"delay\":42}\n200"
			}
			return "{\"now\":\"pool\"}\n200"
		}
		return c.call(method, path, data)
	}
	if code := e.Apply(context.Background()); code != ExitRestored || e.NetworkState != "verified" || e.NetworkIssue != "reload_request" || len(calls) != 2 {
		t.Fatal(code, e.NetworkState, calls, s.text())
	}
	for _, n := range calls {
		if n != 1 {
			t.Fatal("redundant checks")
		}
	}
}

func TestHotRecoveryNeverClaimsUnverifiedEgress(t *testing.T) {
	for _, restore := range []bool{true, false} {
		b, gen, run := hotBox(t)
		c := &ctlRec{putOK: true, revOK: true, ver: "200"}
		e, s := hotEngine(b, run, c)
		e.GenerationID = gen
		count := 0
		e.networkProbe = func(context.Context, string, string) bool { count++; return restore && c.puts == 2 }
		code := e.Apply(context.Background())
		e.Close()
		if code != ExitRestored || c.puts != 2 || e.NetworkIssue != "egress_dns" || count != 6 || (e.NetworkState == "unverified") == restore {
			t.Fatal(code, c.puts, count, e.NetworkState, s.text())
		}
	}
}
func TestHotCacheRecoveryNoOverwriteOrLink(t *testing.T) {
	root := t.TempDir()
	tmp := t.TempDir()
	var warnings []string
	e := Engine{Warn: func(s string) { warnings = append(warnings, s) }}
	e.Env.RuleDir = root
	b := ruleBackup{dir: tmp, files: []string{"lost.txt", "empty.txt", "good.txt", "link.txt"}}
	for _, f := range b.files {
		if err := os.WriteFile(filepath.Join(tmp, f), []byte("known"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(root, "empty.txt"), nil, 0600)
	os.WriteFile(filepath.Join(root, "good.txt"), []byte("new"), 0600)
	os.Symlink("empty.txt", filepath.Join(root, "link.txt"))
	e.recoverRules(b)
	for f, want := range map[string]string{"lost.txt": "known", "empty.txt": "known", "good.txt": "new"} {
		if got, _ := os.ReadFile(filepath.Join(root, f)); string(got) != want {
			t.Fatal(f, string(got))
		}
	}
	if _, err := os.Readlink(filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 2 || warnings[0] != "[provider] 规则缓存已补回（缺失 1，空文件 1），等待内核复验" ||
		e.SourceIssue != "规则缓存补回未确认（读写或校验失败）" || warnings[1] != "[provider] "+e.SourceIssue {
		t.Fatal(warnings)
	}
	e.SourceIssue = ""
	warnings = nil
	b.files = b.files[:3]
	e.recoverRules(b)
	if len(warnings) != 0 || e.SourceIssue != "" {
		t.Fatal("unnecessary recovery reported", warnings)
	}
}

func TestHotCacheBudget(t *testing.T) {
	dir := t.TempDir()
	b := ruleBackup{dir: t.TempDir()}
	left := ruleBackupLimit
	for _, item := range []struct {
		name string
		size int64
	}{
		{"first", 3 << 20}, {"over", 2 << 20}, {"small", 128}, {"empty", 0}, {"missing", -1},
	} {
		if item.size >= 0 {
			f, err := os.Create(filepath.Join(dir, item.name))
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Truncate(item.size); err != nil {
				t.Fatal(err)
			}
			f.Close()
		}
		left -= b.protectFile(dir, item.name, left)
	}
	if left != (1<<20)-128 || strings.Join(b.files, ",") != "first,small" || b.state.limited != 1 {
		t.Fatal(left, b)
	}
	if _, err := os.Lstat(filepath.Join(b.dir, "over")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var warnings []string
	e := Engine{Warn: func(s string) { warnings = append(warnings, s) }}
	e.Env.RuleDir = dir
	e.recoverRules(b)
	if len(warnings) != 1 || e.SourceIssue != "规则缓存已保护 2 份，另有 1 份超出 4 MiB 额度" {
		t.Fatal(warnings)
	}
}

func TestHotCacheSummary(t *testing.T) {
	var warnings []string
	e := Engine{Warn: func(s string) { warnings = append(warnings, s) }}
	b := ruleBackup{state: cacheSummary{pressure: true}}
	for range 50 {
		for _, r := range []platform.CacheResult{platform.CacheNoSpace, platform.CacheNoLink, platform.CacheChanged, platform.CacheFailed} {
			b.state.record(r)
		}
	}
	e.recoverRules(b)
	want := "规则缓存补回未确认（内存保护、存储空间不足、无法创建硬链接、目标已变化、读写或校验失败）"
	if len(warnings) != 1 || warnings[0] != "[provider] "+want || e.SourceIssue != want || len(e.SourceIssue) > 180 {
		t.Fatal(warnings)
	}
}
func TestHotProviderWarningRedacted(t *testing.T) {
	b, gen, run := hotBox(t)
	e, s := hotEngine(b, run, &ctlRec{putOK: true, ver: "200"})
	defer e.Close()
	e.GenerationID = gen
	if e.Apply(context.Background()) != 0 {
		t.Fatal(s.text())
	}
	e.SourceIssue = ""
	e.sourceMessages([]byte("[Provider] sub_a pull error: 404 Not Found private-token.value\n[Provider] sub_ax pull error: secret"))
	e.sourceMessages([]byte("[Provider] sk_reject pull error: private-token"))
	if e.SourceIssue != "订阅 1 更新失败（HTTP 404）、规则集 sk_reject 更新失败" || strings.Contains(s.text(), "private-token") {
		t.Fatal(e.SourceIssue)
	}
}
