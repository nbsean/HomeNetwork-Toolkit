package runtime

import "github.com/nbsean/HomeNetwork-Toolkit/internal/platform"

// Snapshots builds the snapshots body. A missing directory returns errCode
// "E_UNAVAILABLE" (body nil); the envelope is added by surface.
func Snapshots(cfg platform.Config) (map[string]any, string) {
	if !isDir(cfg.SnapshotDir) {
		return nil, "E_UNAVAILABLE"
	}
	items, total, truncated, latestEpoch, latestMtime := cfg.Snapshots(cfg.MaxSnapshots)
	arr := make([]any, 0, len(items))
	for _, it := range items {
		arr = append(arr, map[string]any{
			"name":  clean(it.Name),
			"size":  it.Size,
			"mtime": strOrNull(clean(it.Mtime)),
		})
	}
	return map[string]any{
		"dir":          clean(cfg.SnapshotDir),
		"total":        total,
		"truncated":    truncated,
		"latest_epoch": latestEpoch,
		"latest_mtime": strOrNull(clean(latestMtime)),
		"snapshots":    arr,
	}, ""
}
