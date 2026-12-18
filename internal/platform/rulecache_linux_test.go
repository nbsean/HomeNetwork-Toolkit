// SPDX-License-Identifier: GPL-3.0-or-later
package platform

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCopyRuleCacheBounds(t *testing.T) {
	dir := t.TempDir()
	src, dst, link := filepath.Join(dir, "source"), filepath.Join(dir, "private"), filepath.Join(dir, "link")
	if err := os.WriteFile(src, []byte("cache"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, link); err != nil {
		t.Fatal(err)
	}
	if CopyRuleCache(src, dst, 4) >= 0 || CopyRuleCache(link, dst, 5) >= 0 || CopyRuleCache(src, link, 5) >= 0 {
		t.Fatal("accepted oversize or symlink")
	}
	if CopyRuleCache(src, dst, 5) != 5 || CopyRuleCache(src, dst, 5) >= 0 {
		t.Fatal("exclusive bounded copy failed")
	}
	if !MatchesPrivateFile(dst, []byte("cache")) {
		t.Fatal("bad private copy")
	}
}

func TestDecodeDomainCacheLimits(t *testing.T) {
	core := filepath.Join(t.TempDir(), "converter")
	const script = `#!/bin/sh
test "$*" = 'convert-ruleset domain mrs /dev/stdin /dev/stdout' || exit 7
cat /dev/stdin > /dev/null
printf '+.example.invalid\n' > /dev/stdout
`
	if err := os.WriteFile(core, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	b := []byte{0x28, 0xb5, 0x2f, 0xfd}
	if string(DecodeDomainCache(context.Background(), core, b, 100)) != "+.example.invalid\n" {
		t.Fatal("conversion failed")
	}
	if DecodeDomainCache(context.Background(), core, b, 4) != nil {
		t.Fatal("partial output accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if DecodeDomainCache(ctx, core, b, 100) != nil || DecodeDomainCache(context.Background(), core, []byte("bad"), 100) != nil {
		t.Fatal("invalid input accepted")
	}
}

func TestRestoreRuleCacheGuards(t *testing.T) {
	dir := t.TempDir()
	src, link, dst := filepath.Join(dir, "src"), filepath.Join(dir, "link"), filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, link); err != nil {
		t.Fatal(err)
	}
	if RestoreRuleCache(src, dst, 3) != CacheFailed || RestoreRuleCache(link, dst, 4) != CacheFailed || RestoreRuleCache(src, link, 4) != CacheFailed {
		t.Fatal("oversize or symlink accepted")
	}
	if err := os.Chmod(src, 0644); err != nil {
		t.Fatal(err)
	}
	if RestoreRuleCache(src, dst, 4) != CacheFailed {
		t.Fatal("unprotected backup accepted")
	}
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		t.Fatal("partial publication")
	}
	if err := os.Chmod(src, 0600); err != nil {
		t.Fatal(err)
	}
	if RestoreRuleCache(src, dst, 4) != CacheFilledMissing || !MatchesPrivateFile(dst, []byte("test")) {
		t.Fatal("missing file")
	}
	if err := os.WriteFile(src, []byte("next"), 0600); err != nil {
		t.Fatal(err)
	}
	if RestoreRuleCache(src, dst, 4) != CacheKept || !MatchesPrivateFile(dst, []byte("test")) {
		t.Fatal("new result overwritten")
	}
	if err := os.Truncate(dst, 0); err != nil {
		t.Fatal(err)
	}
	if RestoreRuleCache(src, dst, 4) != CacheFilledEmpty || !MatchesPrivateFile(dst, []byte("next")) {
		t.Fatal("empty file")
	}
	if err := os.Symlink(dir, filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	if RestoreRuleCache(src, filepath.Join(dir, "other", "secondary"), 4) != CacheFailed {
		t.Fatal("followed parent symlink")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 4 {
		t.Fatal("temporary file leak")
	}
}

func TestCopyRuleCacheRevisionChanged(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	reader, revision := openRuleCache(src, 10)
	if reader == nil {
		t.Fatal("source")
	}
	defer reader.Close()
	if err := os.Truncate(src, 4); err != nil {
		t.Fatal(err)
	}
	out, err := os.CreateTemp(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	if copyCacheData(out, reader, revision) == nil {
		t.Fatal("changed source accepted")
	}
}

func TestRuleCachePublishConcurrent(t *testing.T) {
	dir := t.TempDir()
	tmp, dst := filepath.Join(dir, "temp"), filepath.Join(dir, "dst")
	if err := os.WriteFile(tmp, []byte("backup"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, nil, 0600); err != nil {
		t.Fatal(err)
	}
	empty, err := os.Lstat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("live"), 0600); err != nil {
		t.Fatal(err)
	}
	// The core writes a result after the initial check, before publication.
	for _, observed := range []os.FileInfo{nil, empty} {
		if got := publishCache(tmp, dst, observed); got != CacheChanged || !MatchesPrivateFile(dst, []byte("live")) {
			t.Fatal(got)
		}
	}
}

func TestRuleCacheWriteErrors(t *testing.T) {
	for reason, want := range map[syscall.Errno]CacheResult{
		syscall.ENOSPC: CacheNoSpace, syscall.EDQUOT: CacheNoSpace,
		syscall.EPERM: CacheNoLink, syscall.EOPNOTSUPP: CacheNoLink, syscall.ENOSYS: CacheNoLink,
		syscall.EEXIST: CacheChanged, syscall.EIO: CacheFailed,
	} {
		if got := cacheLinkError(&os.LinkError{Op: "link", Old: "private", New: "other", Err: reason}); got != want {
			t.Fatal(reason, got)
		}
	}
	if CacheWriteError(&os.PathError{Op: "create", Path: "private", Err: syscall.EPERM}) != CacheFailed {
		t.Fatal("unrelated permissions error attributed to hard link")
	}
	// Exercise the actual copy path without filling a disk or bypassing fsync.
	src := filepath.Join(t.TempDir(), "src")
	if err := os.WriteFile(src, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	reader, info := openRuleCache(src, 10)
	if reader == nil {
		t.Fatal("source")
	}
	defer reader.Close()
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := CacheWriteError(copyCacheData(full, reader, info)); got != CacheNoSpace {
		t.Fatal(got)
	}
}
