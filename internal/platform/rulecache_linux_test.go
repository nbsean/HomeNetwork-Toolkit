// SPDX-License-Identifier: GPL-3.0-or-later
package platform

import (
	"context"
	"os"
	"path/filepath"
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
