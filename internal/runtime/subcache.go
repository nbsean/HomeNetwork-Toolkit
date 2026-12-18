// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// VisitSubCache bounds diagnostics and maintenance. Do not recurse, read
// provider contents for a status query, or expose names or source keys.
func VisitSubCache(dir string, visit func(name, key string, parked bool, fi os.FileInfo)) bool {
	if sec, err := os.Lstat(filepath.Dir(dir)); err != nil || !sec.IsDir() {
		return os.IsNotExist(err)
	}
	parent, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return true
	}
	if err != nil || !platform.PrivateCacheDirectory(parent) {
		return false
	}
	d, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer d.Close()
	if info, err := d.Stat(); err != nil || !os.SameFile(parent, info) {
		return false
	}
	complete := true
	for left := 512; left >= 0; {
		names, err := d.Readdirnames(min(16, left+1))
		if err == io.EOF {
			end, err := os.Lstat(dir)
			return complete && err == nil && platform.SameRevision(parent, end)
		}
		if err != nil || len(names) > left {
			return false
		}
		left -= len(names)
		for _, file := range names {
			name, suffix, ok := strings.Cut(file, ".yaml")
			if !ok || !strings.HasPrefix(name, "sub_") || !intent.ValidID(name[4:]) {
				continue
			}
			key, parked := strings.CutSuffix(strings.TrimPrefix(suffix, "."), ".park")
			if suffix != "" && suffix != ".unbound" && suffix != ".failed" &&
				(!strings.HasPrefix(suffix, ".") || len(key) != 64 || strings.Trim(key, "0123456789abcdef") != "") {
				continue
			}
			fi, err := os.Lstat(filepath.Join(dir, file))
			if err != nil || !fi.Mode().IsRegular() {
				complete = false
				continue
			}
			visit(name, key, parked, fi)
		}
	}
	return false
}

// SubscriptionCacheUsage reports logical payload bytes, excluding owner
// markers and live copies. Legacy, failed and unbound files stay untouched.
func SubscriptionCacheUsage(sec string) map[string]any {
	var verified, parked, legacy, other int64
	complete := VisitSubCache(filepath.Join(sec, ".lkg"), func(_, key string, held bool, fi os.FileInfo) {
		switch {
		case key == "":
			legacy += fi.Size()
		case key == "failed" || key == "unbound":
			other += fi.Size()
		case held:
			parked += fi.Size()
		default:
			verified += fi.Size()
		}
	})
	return map[string]any{
		"verified_bytes": verified, "parked_bytes": parked, "legacy_bytes": legacy,
		"other_bytes": other, "total_bytes": verified + parked + legacy + other, "partial": !complete,
	}
}
