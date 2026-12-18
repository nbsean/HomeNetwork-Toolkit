package txn

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// createSnapshot ports create_snapshot (homenet:433-448): prune to make room
// (KEEP_SNAPSHOTS-1, at least 1) under the already-held engine lock, then
// policy.CreateSnapshot. Returns the archive path or "" on failure.
func (e *Engine) createSnapshot() string {
	if os.MkdirAll(e.Env.BackupDir, 0o700) != nil || os.Chmod(e.Env.BackupDir, 0o700) != nil {
		return ""
	}
	keep := e.Env.KeepSnapshots - 1
	if keep < 1 {
		keep = 1
	}
	e.prune(keep)
	res := policy.CreateSnapshot(e.Env.BackupDir, e.Env.SnapshotRoot, e.Env.OpenClashDir,
		e.Env.MinFreeMiB, e.liveCfg(), e.Env.RestoreRoot)
	out, errText, code := res.OutText, res.ErrText, res.Code
	e.stderrRaw(errText)
	if code != 0 {
		return ""
	}
	archive := strings.TrimRight(out, "\n")
	if archive == "" || !isFile(archive) {
		return ""
	}
	if compiler.SaveAppliedRecord(e.v4Staging(), e.liveCfg(), archive+".applied.json") != nil {
		removeSnapshot(archive)
		return ""
	}
	return archive
}

// protectedRefs collects the snapshot names that must never be pruned:
// pending, last, .tx-active-snapshot and tx-state.json's snapshot.
func (e *Engine) protectedRefs() map[string]bool {
	refs := map[string]bool{}
	for _, m := range []string{"pending", "last", ".tx-active-snapshot"} {
		if r := markerRef(e.backup(m)); r != "" {
			refs[r] = true
		}
	}
	if r := e.txStateSnapshot(); r != "" {
		refs[r] = true
	}
	return refs
}

// txStateSnapshot ports _read_tx_state_snapshot + `tr -d` ("" on error).
func (e *Engine) txStateSnapshot() string {
	b, err := platform.ReadRegularFile(e.backup("tx-state.json"), 4096)
	if err != nil {
		return ""
	}
	var st map[string]any
	if json.Unmarshal(b, &st) != nil {
		return ""
	}
	s, _ := st["snapshot"].(string)
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
}

type snapFile struct {
	path  string
	mtime int64
}

// snapshotsNewestFirst lists the snapshots, newest first (`ls -1t`). v2.4.0:
// one family for list, prune and rollback: openclash-backup-*.tar.gz names
// that pass the rollback name gate (other archives in the directory, such as
// a hand-made backup, are never listed or deleted).
func (e *Engine) snapshotsNewestFirst() []snapFile {
	matches, _ := filepath.Glob(filepath.Join(e.Env.BackupDir, "openclash-backup-*.tar.gz"))
	var out []snapFile
	for _, m := range matches {
		if !platform.RollbackSnapshotNameOK(filepath.Base(m)) {
			continue
		}
		if st, err := os.Lstat(m); err == nil && st.Mode().IsRegular() {
			out = append(out, snapFile{m, st.ModTime().UnixNano()})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].mtime != out[j].mtime {
			return out[i].mtime > out[j].mtime
		}
		return out[i].path < out[j].path
	})
	return out
}

// prune is the native port of `backup-manager.sh prune --keep N` run under
// the engine lock this process already holds: keep the newest N, never
// delete a protected (pending/last/active/tx-state) snapshot. It runs after a
// committed apply: a snapshot that cannot be deleted is a warning only, the
// apply has succeeded.
func (e *Engine) prune(keep int) {
	for _, f := range e.pruneList(keep) {
		if !removeSnapshot(f.path) {
			e.Warn("清理旧快照失败（不影响本次生效）: " + filepath.Base(f.path))
		}
	}
}

// pruneList is the snapshots a prune with keep would delete.
func (e *Engine) pruneList(keep int) []snapFile {
	files := e.snapshotsNewestFirst()
	if keep < 1 || len(files) <= keep {
		return nil
	}
	protected := e.protectedRefs()
	kept := 0
	var out []snapFile
	for _, f := range files {
		if protected[filepath.Base(f.path)] || kept < keep {
			kept++
			continue
		}
		out = append(out, f)
	}
	return out
}

// removeSnapshot deletes the archive, then its checksum (a checksum without
// its archive is harmless; the reverse would leave an unverifiable archive).
func removeSnapshot(path string) bool {
	for _, f := range []string{path, path + ".sha256", path + ".applied.json"} {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			return false
		}
	}
	return true
}
