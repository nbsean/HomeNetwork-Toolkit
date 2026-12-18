// SPDX-License-Identifier: GPL-3.0-or-later
package txn

import (
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// Only a confirmed commit can retire a redundant holding copy. No archive
// needs to be unpacked: even a rollback to that exact source retains its
// independent byte-identical LKG. Never expire the last copy by age.
func (e *Engine) trimSubscriptions() {
	if e.DryRun || e.adopting || len(e.newSubs) == 0 || e.hasMarker("pending") || e.hasMarker("tx-state.json") {
		return
	}
	e.trimOldParks(time.Now().Add(-7 * 24 * time.Hour))
}

func (e *Engine) trimOldParks(cutoff time.Time) {
	dir := e.lkgDir()
	// At most eight comparisons and 4 MiB per side, in 8 KiB chunks.
	remaining := 8
	var budget int64 = maxSeedBytes
	runtime.VisitSubCache(dir, func(name, key string, held bool, fi os.FileInfo) {
		active := e.newSubs[name]
		if !held || remaining == 0 || active == "" || active == key || e.oldSubs[name] == key ||
			fi.Size() == 0 || fi.Size() > budget || !fi.ModTime().Before(cutoff) {
			return
		}
		remaining--
		_, avail, ok := platform.LoadPaths().Meminfo()
		if kb, err := strconv.Atoi(avail); !ok || err != nil || kb < 40*1024 {
			budget = 0
			return
		}
		if !platform.MatchesPrivateFile(filepath.Join(dir, name+".owner"), []byte(active)) {
			return
		}
		// A later restore copies the LKG instead of linking a held file.
		// Keep the fast path if there is no headroom for the private copy.
		fs, err := platform.Statfs(dir)
		reserve := uint64(max(0, e.Env.MinFreeMiB)) << 20
		if err != nil || fs.AvailableBytes < reserve+uint64(fi.Size())+8*fs.BlockSize {
			return
		}
		budget -= fi.Size()
		platform.DiscardDuplicatePark(e.lkgFile(name, key)+".park", fi, cutoff)
	})
}
