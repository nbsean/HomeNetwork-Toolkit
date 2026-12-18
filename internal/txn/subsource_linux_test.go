//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

func TestSubscriptionCacheIsolation(t *testing.T) {
	b, e, log := lkgBox(t)
	src := pp(b, "sub_a.yaml")
	old := subSources{"sub_a": strings.Repeat("a", 64)}
	next := subSources{"sub_a": strings.Repeat("b", 64)}
	legacy := filepath.Join(e.lkgDir(), "sub_a.yaml")
	if platform.EnsurePrivateDir(e.lkgDir()) != nil || platform.WritePrivateFile(legacy, []byte("legacy")) != nil {
		t.Fatal("fixture")
	}
	e.restoreLKGIfBroken(old)
	if _, err := os.Lstat(src); !os.IsNotExist(err) {
		t.Fatal("unbound backup was restored")
	}
	if platform.WritePrivateFile(src, []byte("old")) != nil {
		t.Fatal("seed")
	}
	e.saveLKG(map[string]int{"sub_a": 1}, old)
	if os.Remove(src) != nil {
		t.Fatal("missing live fixture")
	}
	e.restoreLKGIfBroken(next)
	if _, err := os.Lstat(src); !os.IsNotExist(err) {
		t.Fatal("restored across sources")
	}
	e.restoreLKGIfBroken(old)
	if !platform.MatchesPrivateFile(src, []byte("old")) || !platform.MatchesPrivateFile(legacy, []byte("legacy")) {
		t.Fatal("same source restore or legacy retention")
	}
	if !e.alignSubscriptions(old, next) || platform.WritePrivateFile(src, []byte("new")) != nil {
		t.Fatal("change")
	}
	e.saveLKG(map[string]int{"sub_a": 1}, next)
	if !e.alignSubscriptions(next, old) || !platform.MatchesPrivateFile(src, []byte("old")) ||
		!platform.MatchesPrivateFile(e.lkgFile("sub_a", next["sub_a"]), []byte("new")) {
		t.Fatal("source switch lost old or new provider")
	}
	bad := subSources{"sub_a": strings.Repeat("c", 64)}
	if !e.alignSubscriptions(old, bad) || platform.WritePrivateFile(src, []byte("failed")) != nil ||
		!e.alignSubscriptions(old, old) || !platform.MatchesPrivateFile(src, []byte("old")) ||
		!e.alignSubscriptions(old, bad) {
		t.Fatal("failed source rollback")
	}
	e.restoreLKGIfBroken(bad)
	if _, err := os.Lstat(src); !os.IsNotExist(err) {
		t.Fatal("retry used a rejected candidate")
	}
	if strings.Contains(log.text(), old["sub_a"]) || strings.Contains(log.text(), next["sub_a"]) {
		t.Fatal("source digest in log")
	}
}

func TestSubscriptionReplacementApply(t *testing.T) {
	for _, state := range []string{"hot-empty", "hot-ok", "cold-empty", "running", "published"} {
		t.Run(state, func(t *testing.T) {
			b, _, run := hotBox(t)
			st, err := vault.Load(b.etc)
			const canary = "CANARY_NEW_SOURCE"
			if err != nil || st.Put("sub_url", vault.Cred{Type: vault.TypeURL, Value: "https://sub.example.net/x?k=" + canary}, "2026-01-02T00:00:00Z") != nil || vault.Save(b.etc, st) != nil {
				t.Fatal("URL rotation fixture")
			}
			src := pp(b.box, "sub_a.yaml")
			if os.MkdirAll(filepath.Dir(src), 0700) != nil || platform.WritePrivateFile(src, []byte("original")) != nil {
				t.Fatal("seed")
			}
			gen := b.sync(t)
			c := &ctlRec{putOK: true, revOK: true, ver: "200", subs: `{"providers":{"sub_a":{"proxies":[]}}}`}
			if state != "hot-empty" && state != "cold-empty" {
				c.subs = `{"providers":{"sub_a":{"proxies":[{"name":"ok"}]}}}`
			}
			e, log := hotEngine(b, run, c)
			e.GenerationID = gen
			e.Env.HotReloadOff = state == "cold-empty"
			e.Ctl = func(method, path, body string) string {
				if method == "PUT" && c.puts == 0 {
					if _, err := os.Lstat(src); !os.IsNotExist(err) {
						t.Fatal("candidate inherited original cache")
					}
					if platform.WritePrivateFile(src, []byte("candidate")) != nil {
						t.Fatal("candidate write")
					}
				}
				return c.call(method, path, body)
			}
			oldRun, _ := os.ReadFile(run)
			oldSource, _ := os.ReadFile(b.v4Target())
			if state == "running" || state == "published" {
				injected := false
				e.networkProbe = func(context.Context, string, string) bool {
					if !injected {
						injected = true
						// Make the runtime write fail, or make promotion reject a
						// changed staged file after the core loaded the new URL.
						if state == "running" {
							if os.Rename(run, run+".held") != nil || os.Mkdir(run, 0700) != nil {
								t.Fatal("running fixture")
							}
						} else if os.WriteFile(e.v4.staged.Config, []byte("changed"), 0600) != nil {
							t.Fatal("staging fixture")
						}
					}
					return true
				}
			}
			ctx := context.Background()
			code := e.Apply(ctx)
			e.Close()
			if strings.Contains(log.text(), canary) {
				t.Fatal("source in log")
			}
			if state == "running" || state == "published" {
				if code == ExitOK || !platform.MatchesPrivateFile(src, []byte("original")) || !platform.MatchesPrivateFile(b.v4Target(), oldSource) {
					t.Fatalf("source split after %s failure, exit %d", state, code)
				}
				if state == "running" {
					if code != ExitRestoreF || !e.hasMarker("pending") || os.Remove(run) != nil || os.Rename(run+".held", run) != nil {
						t.Fatal("uncertain disk state retired recovery")
					}
					r, _ := b.engine(true)
					defer r.Close()
					if r.Rollback(ctx, "") != ExitOK || !platform.MatchesPrivateFile(src, []byte("original")) {
						t.Fatal("retry after write failure")
					}
				} else if code != ExitRestored || c.puts != 2 || !platform.MatchesPrivateFile(run, oldRun) {
					t.Fatal("candidate left in running file")
				}
				return
			}
			if state == "hot-ok" {
				if code != ExitOK || !platform.MatchesPrivateFile(src, []byte("candidate")) {
					t.Fatalf("replacement: %d", code)
				}
				r, _ := b.engine(true)
				defer r.Close()
				if r.Rollback(ctx, "") != ExitOK {
					t.Fatal("manual rollback")
				}
			} else if code != ExitRestored || state == "hot-empty" && c.puts != 2 {
				t.Fatalf("replacement without verified nodes: %d, puts=%d", code, c.puts)
			}
			if !platform.MatchesPrivateFile(src, []byte("original")) {
				t.Fatal("failed to restore original provider")
			}
		})
	}
}

func TestSubscriptionRemovalAndIDReuse(t *testing.T) {
	b, e, _ := lkgBox(t)
	live := pp(b, "sub_a.yaml")
	old := subSources{"sub_a": strings.Repeat("a", 64)}
	next := subSources{"sub_a": strings.Repeat("b", 64)}
	if platform.WritePrivateFile(live, []byte("old")) != nil || !e.alignSubscriptions(old, old) {
		t.Fatal("unchanged subscription")
	}
	if _, err := os.Lstat(e.lkgDir()); !os.IsNotExist(err) {
		t.Fatal("same source created extra state")
	}
	e.saveLKG(map[string]int{"sub_a": 1}, old)
	if platform.WritePrivateFile(live, []byte("latest")) != nil || !e.alignSubscriptions(old, nil) {
		t.Fatal("remove after manual refresh")
	}
	if _, err := os.Lstat(live); !os.IsNotExist(err) {
		t.Fatal("removed provider still in live slot")
	}
	// A failed apply with no remaining providers must undo the move.
	if !e.alignSubscriptions(old, old) || !platform.MatchesPrivateFile(live, []byte("latest")) {
		t.Fatal("removal rollback lost the refreshed nodes")
	}
	if !e.alignSubscriptions(old, nil) || !e.alignSubscriptions(nil, next) {
		t.Fatal("reuse ID")
	}
	e.restoreLKGIfBroken(next)
	if _, err := os.Lstat(live); !os.IsNotExist(err) {
		t.Fatal("reused ID inherited another subscription")
	}
	if platform.WritePrivateFile(live, []byte("new")) != nil || !e.alignSubscriptions(next, old) {
		t.Fatal("restore before removal")
	}
	e.restoreLKGIfBroken(old)
	if !platform.MatchesPrivateFile(live, []byte("latest")) {
		t.Fatal("new ID owner or stale backup replaced the old live cache")
	}
}

func TestSubscriptionRemovalManualRollback(t *testing.T) {
	b, _, _ := hotBox(t)
	live := pp(b.box, "sub_a.yaml")
	legacy := filepath.Join(b.sec, ".lkg", "sub_a.yaml")
	if os.MkdirAll(filepath.Dir(live), 0700) != nil || platform.EnsurePrivateDir(filepath.Dir(legacy)) != nil ||
		platform.WritePrivateFile(live, []byte("latest")) != nil || platform.WritePrivateFile(legacy, []byte("legacy")) != nil {
		t.Fatal("legacy cache fixture")
	}
	doc := v4Doc(true)
	doc["airports"] = []any{}
	n := doc["self_nodes"].([]any)[0].(map[string]any)
	n["mode"], n["via"] = "direct", nil
	writeV4(t, b.etc, doc, 3)
	e, log := b.engine(true)
	e.GenerationID, e.Env.HotReloadOff = b.sync(t), true
	ctx := context.Background()
	code := e.Apply(ctx)
	e.Close()
	if code != ExitOK {
		t.Fatalf("remove last subscription: %d\n%s", code, log.text())
	}
	r, _ := b.engine(true)
	defer r.Close()
	if r.Rollback(ctx, "") != ExitOK || !platform.MatchesPrivateFile(live, []byte("latest")) ||
		!platform.MatchesPrivateFile(legacy, []byte("legacy")) {
		t.Fatal("manual rollback did not restore the last live cache alongside the unbound backup")
	}
}
