// SPDX-License-Identifier: GPL-3.0-or-later
package policy

import (
	"os"
	"path/filepath"
)

// Compare only our two fixed regular files. No arbitrary path from a manifest
// is ever opened or returned. This uses the actual restore preflight.
func SnapshotReview(dir, file, root string) map[string]any {
	result := map[string]any{"settings": "unknown", "policy": "unknown"}
	for _, p := range []string{file, file + ".sha256"} {
		fi, e := os.Lstat(p)
		if e != nil || !fi.Mode().IsRegular() || fi.Size() > 16<<20 || p != file && fi.Size() > 4096 {
			return nil
		}
	}
	_, _, rc := restoreWithReview(dir, file, root, true, func(s *managedSnapshot, reload bool) {
		result["reload"] = reload
		for _, t := range s.targets {
			var key string
			switch t.rel {
			case "etc/config/openclash":
				key = "settings"
			case "etc/openclash/config/HomeNet-v4.yaml":
				key = "policy"
			default:
				continue
			}
			path := filepath.Join(root, t.rel)
			if !pyCommonpathContains(pyRealpath(root), pyRealpath(path)) {
				continue
			}
			f, e := os.Lstat(path)
			switch {
			case os.IsNotExist(e) && t.state == "absent":
				result[key] = "same"
			case os.IsNotExist(e):
				result[key] = "create"
			case e != nil || !f.Mode().IsRegular() || f.Size() > 16<<20:
				continue
			case t.state == "absent":
				result[key] = "remove"
			default:
				v, _ := t.spec.raw("sha256")
				expected, ok := rawJSONString(v)
				if !ok || !sha256HexPattern.MatchString(expected) {
					continue
				}
				if current, e := SHA256File(path); e == nil {
					if current == expected {
						result[key] = "same"
					} else {
						result[key] = "replace"
					}
				}
			}
		}
	})
	if rc != 0 {
		return nil
	}
	return result
}
