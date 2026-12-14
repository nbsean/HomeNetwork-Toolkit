// SPDX-License-Identifier: GPL-3.0-or-later
package txn

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// The compiler emits quoted relative paths. Unrecognized providers or
// missing inputs are never eligible for reuse.
var providerPath = regexp.MustCompile(`(?m)^ +path: "\./((?:proxy|rule)_provider/[^/"]+)"$`)

func (e *Engine) precheckKey(raw []byte) string {
	return e.inputKey(context.Background(), raw)
}
func (e *Engine) inputKey(ctx context.Context, raw []byte) string {
	var b bytes.Buffer
	b.WriteString("precheck-v1:" + policy.SHA256Bytes(raw))
	add := func(path string) bool {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return false
		}
		var digest string
		if path == e.Env.CoreBin {
			digest, err = runtime.CoreDigest(ctx, path)
		} else {
			digest, err = policy.SHA256File(path)
		}
		if err != nil {
			return false
		}
		b.WriteByte(0)
		b.WriteString(path)
		b.WriteByte(0)
		b.WriteString(digest)
		return true
	}
	if !add(e.Env.CoreBin) {
		return ""
	}
	paths := providerPath.FindAllSubmatch(raw, -1)
	if len(paths) == 0 || len(paths) != bytes.Count(raw, []byte("path: \"./")) {
		return ""
	}
	for _, p := range paths {
		name := string(p[1])
		if strings.HasPrefix(name, "rule_provider/") {
			if !(strings.HasSuffix(name, ".mrs") || strings.HasPrefix(name, "rule_provider/sk_") && strings.HasSuffix(name, ".txt")) || !add(filepath.Join(e.Env.RuleDir, filepath.Base(name))) {
				return ""
			}
		} else if !strings.HasPrefix(name, "proxy_provider/sub_") || !strings.HasSuffix(name, ".yaml") || !add(filepath.Join(e.Env.OpenClashDir, name)) {
			return ""
		}
	}
	files, err := os.ReadDir(e.Env.OpenClashDir)
	if err != nil {
		return ""
	}
	for _, f := range files {
		if strings.HasSuffix(f.Name(), ".dat") || strings.HasSuffix(f.Name(), ".mmdb") {
			if !add(filepath.Join(e.Env.OpenClashDir, f.Name())) {
				return ""
			}
		}
	}
	return policy.SHA256Bytes(b.Bytes())
}

// Bound the reuse window, never extend it on a hit. A restored, modified or
// merely staged config must pass a fresh check before becoming eligible.
func (e *Engine) reusePrecheck(raw []byte, key string) bool {
	if key == "" || os.Getenv("HOMENET_FORCE_PRECHECK") == "1" {
		return false
	}
	path := filepath.Join(compiler.PendingDir(e.v4Staging()), "precheck.sha256")
	data, info, err := platform.ReadRegularFileInfo(path, 64)
	if err != nil || info.Mode().Perm() != 0600 || string(data) != key {
		return false
	}
	if age := time.Since(info.ModTime()); age < 0 || age > 15*time.Minute {
		return false
	}
	applied, err := compiler.Applied(e.v4Staging())
	if err != nil || applied.ConfigSHA256 != policy.SHA256Bytes(raw) {
		return false
	}
	live, err := platform.ReadRegularFile(e.v4Target(), maxSeedBytes)
	return err == nil && bytes.Equal(raw, live)
}
