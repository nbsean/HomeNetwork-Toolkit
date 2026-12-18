// SPDX-License-Identifier: GPL-3.0-or-later
package txn

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

func TestSubscriptionCacheUsage(t *testing.T) {
	_, e, _ := lkgBox(t)
	dir := e.lkgDir()
	if usage := runtime.SubscriptionCacheUsage(e.Env.SecDir); usage["partial"] != false || usage["total_bytes"] != int64(0) {
		t.Fatal(usage)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("read-only query created a directory")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("a", 64)
	for tail, size := range map[string]int{"": 1, "." + key: 2, "." + key + ".park": 4, ".unbound": 8, ".failed": 16, ".xyz": 32, ".wrong.park": 64} {
		if err := os.WriteFile(filepath.Join(dir, "sub_a.yaml"+tail), make([]byte, size), 0600); err != nil {
			t.Fatal(err)
		}
	}
	usage := runtime.SubscriptionCacheUsage(e.Env.SecDir)
	for k, want := range map[string]int64{"legacy_bytes": 1, "verified_bytes": 2, "parked_bytes": 4, "other_bytes": 24, "total_bytes": 31} {
		if usage[k] != want || usage["partial"] != false {
			t.Fatal(usage)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "sub_a.yaml"), filepath.Join(dir, "sub_x.yaml")); err != nil {
		t.Fatal(err)
	}
	if usage := runtime.SubscriptionCacheUsage(e.Env.SecDir); usage["partial"] != true || usage["total_bytes"] != int64(31) {
		t.Fatal(usage)
	}
	link := filepath.Join(t.TempDir(), "external")
	if err := os.Symlink(e.Env.SecDir, link); err != nil {
		t.Fatal(err)
	}
	if usage := runtime.SubscriptionCacheUsage(link); usage["partial"] != true || usage["total_bytes"] != int64(0) {
		t.Fatal("followed a linked cache directory", usage)
	}
}

func TestSubscriptionCacheDedupAndRestore(t *testing.T) {
	b, e, _ := lkgBox(t)
	mem := filepath.Join(b.root, "meminfo")
	t.Setenv("HOMENET_PROC_MEMINFO", mem)
	live := pp(b, "sub_a.yaml")
	a := subSources{"sub_a": strings.Repeat("a", 64)}
	c := subSources{"sub_a": strings.Repeat("c", 64)}
	old := e.lkgFile("sub_a", a["sub_a"])
	write := func(path string, data []byte) {
		t.Helper()
		if err := platform.WritePrivateFile(path, data); err != nil {
			t.Fatal(err)
		}
	}
	data := []byte(strings.Repeat("A", 256<<10))
	write(live, data)
	e.saveLKG(map[string]int{"sub_a": 1}, a)
	if !e.alignSubscriptions(a, c) {
		t.Fatal("switch")
	}
	write(live, []byte("current"))
	e.oldSubs, e.newSubs = a, c
	before := runtime.SubscriptionCacheUsage(b.sec)
	future := time.Now().Add(time.Hour)
	write(mem, []byte("MemTotal: 131072 kB\nMemAvailable: 53248 kB\n"))
	e.trimOldParks(future) // previous source protected
	e.oldSubs = c
	e.trimSubscriptions() // grace period
	e.Env.MinFreeMiB = 1 << 30
	e.trimOldParks(future) // unable to reserve a copy during recovery
	e.Env.MinFreeMiB = 0
	write(mem, []byte("MemTotal: 131072 kB\nMemAvailable: 40959 kB\n"))
	e.trimOldParks(future) // low memory
	if !platform.MatchesPrivateFile(old+".park", data) || before["total_bytes"] != int64(2*len(data)) {
		t.Fatal("premature removal", before)
	}
	write(mem, []byte("MemTotal: 131072 kB\nMemAvailable: 53248 kB\n"))
	e.trimOldParks(future)
	after := runtime.SubscriptionCacheUsage(b.sec)
	if !platform.MatchesPrivateFile(old, data) || after["total_bytes"] != int64(len(data)) ||
		!platform.MatchesPrivateFile(live, []byte("current")) {
		t.Fatal("wrong retirement", after)
	}
	t.Logf("verified duplicate logical bytes before=%d after=%d", before["total_bytes"], after["total_bytes"])
	if !e.alignSubscriptions(c, a) {
		t.Fatal("rollback")
	}
	e.restoreLKGIfBroken(a)
	if !platform.MatchesPrivateFile(live, data) || !platform.MatchesPrivateFile(old, data) {
		t.Fatal("rollback did not restore independent live cache")
	}
	if err := os.WriteFile(live, []byte("changed"), 0600); err != nil || !platform.MatchesPrivateFile(old, data) {
		t.Fatal("write to restored cache affected the backup")
	}
}

func TestSubscriptionCacheRetainsUncertainPairs(t *testing.T) {
	_, e, _ := lkgBox(t)
	if err := os.Mkdir(e.lkgDir(), 0700); err != nil {
		t.Fatal(err)
	}
	const name = "sub_a"
	key := strings.Repeat("a", 64)
	active := strings.Repeat("b", 64)
	e.newSubs = subSources{name: active}
	owner := filepath.Join(e.lkgDir(), name+".owner")
	backup := e.lkgFile(name, key)
	held := backup + ".park"
	put := func(path, content string) {
		t.Helper()
		if err := platform.WritePrivateFile(path, []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	keep := func() {
		t.Helper()
		e.trimOldParks(time.Now().Add(time.Hour))
		if _, err := os.Lstat(held); err != nil {
			t.Fatal("retired an unconfirmed copy")
		}
	}
	put(held, "fresh")
	put(backup, "fresh")
	keep() // missing owner
	put(owner, active)
	put(backup, "older")
	keep() // different data, identical size
	put(backup, "fresh")
	if err := os.Chmod(backup, 0644); err != nil {
		t.Fatal(err)
	}
	keep() // unusable for restore
	put(backup, "fresh")
	for _, path := range []string{backup, held} {
		link := path + ".link"
		if err := os.Link(path, link); err != nil {
			t.Fatal(err)
		}
		keep()
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	}
	info, _ := os.Lstat(held)
	put(held, "fresh")
	if platform.DiscardDuplicatePark(held, info, time.Now().Add(time.Hour)) {
		t.Fatal("removed concurrently replaced file")
	}
	if os.Remove(backup) != nil || os.Symlink(held, backup) != nil {
		t.Fatal("symbolic link fixture")
	}
	keep()
}

func TestProviderCacheRequiresCompleteReadback(t *testing.T) {
	b, e, _ := lkgBox(t)
	src := pp(b, "sub_a.yaml")
	dst := e.lkgFile("sub_a", testSources["sub_a"])
	if err := os.WriteFile(src, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	e.saveLKG(runtime.SubNodeCounts(`{"providers":{"sub_a":{"proxies":[{"name":"legacy"}]}}}`), testSources)
	if err := os.WriteFile(src, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	e.saveLKG(runtime.SubNodeCounts(`{"providers":{"sub_a":{"proxies":[{"name":"legacy"},null]}}}`), testSources)
	if !platform.MatchesPrivateFile(dst, []byte("old")) {
		t.Fatal("partial node list replaced the previous backup")
	}
}

func TestProviderCacheWarnings(t *testing.T) {
	b, e, s := lkgBox(t)
	src := pp(b, "sub_private.yaml")
	dst := e.lkgFile("sub_private", testSources["sub_private"])
	if err := os.WriteFile(src, []byte("sensitive"), 0600); err != nil {
		t.Fatal(err)
	}
	nodes := map[string]int{"sub_private": 1}
	e.saveLKG(nodes, testSources)
	e.saveLKG(nodes, testSources)
	if e.SourceIssue != "" {
		t.Fatal("unchanged backup raised an alert")
	}
	if err := os.Rename(dst, dst+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dst+".old", dst); err != nil {
		t.Fatal(err)
	}
	e.saveLKG(nodes, testSources)
	if e.SourceIssue != "订阅缓存备份未确认（读写或校验失败）" {
		t.Fatal(e.SourceIssue)
	}
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	e.restoreLKGIfBroken(testSources)
	if !strings.Contains(e.SourceIssue, "订阅缓存恢复未确认") || !platform.MatchesPrivateFile(dst+".old", []byte("sensitive")) {
		t.Fatal("unsafe restore or missing warning")
	}
	e.SourceIssue = ""
	for _, err := range []error{syscall.ENOSPC, syscall.EDQUOT} {
		e.cacheWarning("备份", platform.CacheWriteError(&os.PathError{Path: dst, Err: err}))
	}
	if e.SourceIssue != "订阅缓存备份未确认（存储空间不足）" || strings.Contains(s.text(), "sub_private") ||
		strings.Contains(s.text(), b.sec) || strings.Contains(s.text(), "sensitive") {
		t.Fatal("cache warnings must be specific, deduplicated and redacted")
	}
}

func TestProviderCacheSkipsUnsafeFiles(t *testing.T) {
	b, e, _ := lkgBox(t)
	src := pp(b, "sub_a.yaml")
	dst := e.lkgFile("sub_a", testSources["sub_a"])
	if err := os.WriteFile(src, []byte("one"), 0600); err != nil {
		t.Fatal(err)
	}
	nodes := map[string]int{"sub_a": 1}
	e.saveLKG(nodes, testSources)
	for _, path := range []string{src, dst} {
		if err := os.Rename(path, path+".keep"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path+".keep", path); err != nil {
			t.Fatal(err)
		}
		if path == src {
			if err := os.WriteFile(path+".keep", []byte("two"), 0600); err != nil {
				t.Fatal(err)
			}
			e.saveLKG(nodes, testSources)
			if data, err := os.ReadFile(dst); err != nil || string(data) != "one" {
				t.Fatal("unexpected replacement from a linked source")
			}
			if err := os.Remove(src); err != nil {
				t.Fatal(err)
			}
		} else {
			e.restoreLKGIfBroken(testSources)
			if _, err := os.Lstat(src); !os.IsNotExist(err) {
				t.Fatal("restored from a linked backup")
			}
		}
	}
}

// Synthetic provider bytes, including the common unchanged case.
func BenchmarkProviderCache(b *testing.B) {
	for _, mode := range []string{"unchanged", "save", "restore"} {
		b.Run(mode, func(b *testing.B) {
			e := Engine{Log: func(string) {}, Warn: func(string) {}}
			e.Env.OpenClashDir, e.Env.SecDir = b.TempDir(), b.TempDir()
			if err := os.Mkdir(e.providerDir(), 0700); err != nil {
				b.Fatal(err)
			}
			src := filepath.Join(e.providerDir(), "sub_a.yaml")
			dst := e.lkgFile("sub_a", testSources["sub_a"])
			const size = 4 << 20
			if err := os.WriteFile(src, make([]byte, size), 0600); err != nil {
				b.Fatal(err)
			}
			nodes := map[string]int{"sub_a": 1}
			e.saveLKG(nodes, testSources)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				check := dst
				if mode == "restore" {
					check = src
					if err := os.Remove(src); err != nil {
						b.Fatal(err)
					}
					e.restoreLKGIfBroken(testSources)
				} else {
					if mode == "save" {
						if err := os.Remove(dst); err != nil {
							b.Fatal(err)
						}
					}
					e.saveLKG(nodes, testSources)
				}
				if fi, err := os.Stat(check); err != nil || fi.Size() != size {
					b.Fatal("missing cache")
				}
			}
		})
	}
}
