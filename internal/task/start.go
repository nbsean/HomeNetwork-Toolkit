package task

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// RunnerArg is argv[1] of the detached runner (blueprint §1.1 row 3).
const RunnerArg = "__task-run"

// LockFD is the runner-side fd number of the inherited task.lock
// (ExtraFiles[0] becomes fd 3).
const LockFD = 3

// StartSpec describes one task_start request. Exe/Env are the runner image
// and environment (surface passes os.Executable() and os.Environ()).
type StartSpec struct {
	Dir    string // $HOMENET_RUN_DIR
	Action string // probe|sync|apply|rollback
	Params map[string]string
	Exe    string
	Env    []string
	Now    func() time.Time // nil = time.Now
}

// Start ports blueprint §2.3: take the task slot flock (BUSY when held),
// GC old task files, atomically write the initial queued file, then spawn
// the detached __task-run runner that inherits the lock fd. The caller's
// copy of the lock fd is closed before Start returns; the runner now owns
// the lock. Only Dir is ever written.
func Start(s StartSpec) (Record, error) {
	dl, ok := Deadline(s.Action)
	if !ok {
		return Record{}, ErrUnknownAction
	}
	if err := prepareDir(s.Dir); err != nil {
		return Record{}, err
	}
	lock, err := platform.TryLockFile(lockPath(s.Dir))
	if errors.Is(err, platform.ErrLocked) {
		return Record{}, ErrBusy
	}
	if err != nil {
		return Record{}, err
	}
	defer lock.Close()
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	gc(s.Dir, MaxTasks-1)
	rec, err := queuedRecord(s, now(), dl)
	if err != nil {
		return Record{}, err
	}
	if err := writeRecord(s.Dir, &rec); err != nil {
		return Record{}, err
	}
	if _, err := platform.SpawnDetached(s.Exe, []string{RunnerArg, rec.TaskID}, s.Env, []*os.File{lock}); err != nil {
		failSpawn(s.Dir, &rec, now())
		return Record{}, err
	}
	return rec, nil
}

func queuedRecord(s StartSpec, now time.Time, dl time.Duration) (Record, error) {
	id, err := newID(now)
	if err != nil {
		return Record{}, err
	}
	var params map[string]string
	if len(s.Params) > 0 {
		params = map[string]string{}
		for k, v := range s.Params {
			params[k] = v
		}
	}
	return Record{
		SchemaVersion: SchemaVersion, TaskID: id, Action: s.Action, State: Queued,
		AcceptedAt: stamp(now), DeadlineSeconds: int(dl / time.Second),
		Params: params, LogTail: []string{},
	}, nil
}

// failSpawn settles a queued record whose runner never started (lock still
// held by the caller, so no runner can race this write).
func failSpawn(dir string, rec *Record, now time.Time) {
	code := 1
	rec.State, rec.FinishedAt, rec.ExitCode = Failed, stamp(now), &code
	rec.ResultCode, rec.Reason = "E_INTERNAL", "runner_spawn_failed"
	_ = writeRecord(dir, rec)
}

// prepareDir creates Dir and Dir/tasks with mode 0700.
func prepareDir(dir string) error {
	for _, d := range []string{dir, tasksDir(dir)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// gc keeps at most keep task files (newest by task id, which sorts by UTC
// time) and removes abandoned atomic-write temp files. Called only from
// Start, under the task slot lock.
func gc(dir string, keep int) {
	entries, err := os.ReadDir(tasksDir(dir))
	if err != nil {
		return
	}
	var ids []string
	for _, e := range entries {
		n := e.Name()
		if !e.Type().IsRegular() {
			continue
		}
		if strings.HasPrefix(n, ".t-") && strings.Contains(n, ".json.tmp.") {
			_ = os.Remove(filepath.Join(tasksDir(dir), n))
			continue
		}
		if id, ok := strings.CutSuffix(n, ".json"); ok && ValidID(id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for len(ids) > keep {
		_ = os.Remove(recPath(dir, ids[0]))
		ids = ids[1:]
	}
}
