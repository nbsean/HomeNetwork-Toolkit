package txn

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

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
		e.Env.MinFreeMiB, e.Env.TargetCfg, e.Env.LandingFile, e.Env.HighRiskFile, e.ruleLink(), e.Env.SecretsFile, e.Env.RestoreRoot)
	out, errText, code := res.OutText, res.ErrText, res.Code
	e.stderrRaw(errText)
	if code != 0 {
		return ""
	}
	archive := strings.TrimRight(out, "\n")
	if archive == "" || !isFile(archive) {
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
	b, err := os.ReadFile(e.backup("tx-state.json"))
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

// snapshotsNewestFirst mirrors `ls -1t $BACKUP_DIR/*.tar.gz`.
func (e *Engine) snapshotsNewestFirst(glob string) []snapFile {
	matches, _ := filepath.Glob(filepath.Join(e.Env.BackupDir, glob))
	var out []snapFile
	for _, m := range matches {
		if st, err := os.Stat(m); err == nil {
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
// delete a protected (pending/last/active/tx-state) snapshot.
func (e *Engine) prune(keep int) {
	if keep < 1 {
		return
	}
	files := e.snapshotsNewestFirst("*.tar.gz")
	if len(files) <= keep {
		return
	}
	protected := e.protectedRefs()
	kept := 0
	for _, f := range files {
		base := filepath.Base(f.path)
		if protected[base] || kept < keep {
			kept++
			continue
		}
		_ = os.Remove(f.path)
		_ = os.Remove(f.path + ".sha256")
	}
}
