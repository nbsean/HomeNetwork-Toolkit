package task

import (
	"errors"
	"io/fs"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Status is the read-only task_status view.
type Status struct {
	Record
	Stale bool `json:"stale"`
}

// Get reads tasks/<id>.json without writing anything, taking no lock and
// spawning nothing. Every string is re-redacted on the way out (I5). A
// queued/running task whose runner is gone is reported with Stale=true; the
// file itself is never rewritten.
func Get(dir, id string) (Status, error) {
	if !ValidID(id) {
		return Status{}, ErrInvalidID
	}
	rec, err := readRecord(recPath(dir, id))
	if errors.Is(err, fs.ErrNotExist) {
		return Status{}, ErrNotFound
	}
	if err != nil {
		return Status{}, err
	}
	if rec.TaskID != id {
		return Status{}, ErrNotFound
	}
	rec.sanitize()
	if rec.LogTail == nil {
		rec.LogTail = []string{}
	}
	return Status{Record: rec, Stale: stale(rec)}, nil
}

// stale reports whether a non-final task has lost its runner: running uses
// the recorded pid+starttime (a recycled pid or zombie counts as gone);
// queued (runner not yet past adoption) looks for a live process whose argv
// carries `__task-run <id>`. Final states are never stale.
func stale(r Record) bool {
	switch r.State {
	case Running:
		if r.RunnerPID > 0 {
			return !platform.ProcAlive(r.RunnerPID, r.RunnerStart)
		}
		return argvGone(r.TaskID)
	case Queued:
		if inSpawnGrace(r.AcceptedAt) {
			return false
		}
		return argvGone(r.TaskID)
	}
	return false
}

// argvGone is true only when a complete, bounded /proc scan proves that no
// process carries the adjacent argv `__task-run <id>`; an inconclusive scan
// (cap hit) never reports stale.
func argvGone(id string) bool {
	running, conclusive := platform.ProcArgvRunning(RunnerArg, id)
	return conclusive && !running
}

// spawnGrace covers the fork→exec window in which the new runner's argv is
// not yet visible in /proc.
const spawnGrace = 5 * time.Second

func inSpawnGrace(accepted string) bool {
	t, err := time.Parse("2006-01-02T15:04:05Z", accepted)
	if err != nil {
		return false
	}
	age := time.Since(t)
	return age >= -time.Second && age < spawnGrace
}
