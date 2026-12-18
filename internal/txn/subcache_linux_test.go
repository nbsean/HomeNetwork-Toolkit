// SPDX-License-Identifier: GPL-3.0-or-later
package txn

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

func TestProviderCacheRequiresCompleteReadback(t *testing.T) {
	b, e, _ := lkgBox(t)
	src := pp(b, "sub_a.yaml")
	dst := filepath.Join(e.lkgDir(), "sub_a.yaml")
	if err := os.WriteFile(src, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	e.saveLKG(runtime.SubNodeCounts(`{"providers":{"sub_a":{"proxies":[{"name":"legacy"}]}}}`))
	if err := os.WriteFile(src, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	e.saveLKG(runtime.SubNodeCounts(`{"providers":{"sub_a":{"proxies":[{"name":"legacy"},null]}}}`))
	if !platform.MatchesPrivateFile(dst, []byte("old")) {
		t.Fatal("partial node list replaced the previous backup")
	}
}

func TestProviderCacheWarnings(t *testing.T) {
	b, e, s := lkgBox(t)
	src := pp(b, "sub_private.yaml")
	dst := filepath.Join(e.lkgDir(), "sub_private.yaml")
	if err := os.WriteFile(src, []byte("sensitive"), 0600); err != nil {
		t.Fatal(err)
	}
	nodes := map[string]int{"sub_private": 1}
	e.saveLKG(nodes)
	e.saveLKG(nodes)
	if e.SourceIssue != "" {
		t.Fatal("unchanged backup raised an alert")
	}
	if err := os.Rename(dst, dst+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dst+".old", dst); err != nil {
		t.Fatal(err)
	}
	e.saveLKG(nodes)
	if e.SourceIssue != "订阅缓存备份未确认（读写或校验失败）" {
		t.Fatal(e.SourceIssue)
	}
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	e.restoreLKGIfBroken()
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
	dst := filepath.Join(e.lkgDir(), "sub_a.yaml")
	if err := os.WriteFile(src, []byte("one"), 0600); err != nil {
		t.Fatal(err)
	}
	nodes := map[string]int{"sub_a": 1}
	e.saveLKG(nodes)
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
			e.saveLKG(nodes)
			if data, err := os.ReadFile(dst); err != nil || string(data) != "one" {
				t.Fatal("unexpected replacement from a linked source")
			}
			if err := os.Remove(src); err != nil {
				t.Fatal(err)
			}
		} else {
			e.restoreLKGIfBroken()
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
			dst := filepath.Join(e.lkgDir(), "sub_a.yaml")
			const size = 4 << 20
			if err := os.WriteFile(src, make([]byte, size), 0600); err != nil {
				b.Fatal(err)
			}
			nodes := map[string]int{"sub_a": 1}
			e.saveLKG(nodes)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				check := dst
				if mode == "restore" {
					check = src
					if err := os.Remove(src); err != nil {
						b.Fatal(err)
					}
					e.restoreLKGIfBroken()
				} else {
					if mode == "save" {
						if err := os.Remove(dst); err != nil {
							b.Fatal(err)
						}
					}
					e.saveLKG(nodes)
				}
				if fi, err := os.Stat(check); err != nil || fi.Size() != size {
					b.Fatal("missing cache")
				}
			}
		})
	}
}
