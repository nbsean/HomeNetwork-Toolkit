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
	// Secret is a one-time credential handed to the runner through an
	// anonymous pipe (T-C V2-5, vps_deploy only): the read end becomes the
	// runner's SecretFD (ExtraFiles[1]; fd 3 stays task.lock) and argv gets
	// SecretArg. It never reaches the task file, argv or the environment;
	// Start overwrites it with clear() before returning.
	Secret []byte
	// Queued publishes a private resume handle while the slot is held,
	// before any child can start work. An error aborts dispatch.
	Queued func(id string) error
}

// SecretFD is the runner-side fd of the secret pipe (ExtraFiles[1]).
const SecretFD = 4

// SecretArg is the runner argv flag announcing SecretFD.
const SecretArg = "--pat-fd=4"

// MaxSecretBytes caps the secret read from the pipe.
const MaxSecretBytes = 512

// Start ports blueprint §2.3: take the task slot flock (BUSY when held),
// GC old task files, atomically write the initial queued file, then spawn
// the detached __task-run runner that inherits the lock fd. The caller's
// copy of the lock fd is closed before Start returns; the runner now owns
// the lock. Only Dir is ever written.
func Start(s StartSpec) (Record, error) {
	defer clear(s.Secret)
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
	if platform.Upgrading() {
		return Record{}, ErrBusy
	}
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
	if s.Queued != nil {
		if err := s.Queued(rec.TaskID); err != nil {
			failSpawn(s.Dir, &rec, now())
			return Record{}, err
		}
	}
	argv, extra := []string{RunnerArg, rec.TaskID}, []*os.File{lock}
	if s.Secret != nil {
		r, err := secretPipe(s.Secret)
		if err != nil {
			failSpawn(s.Dir, &rec, now())
			return Record{}, err
		}
		defer r.Close()
		argv, extra = append(argv, SecretArg), append(extra, r)
	}
	if _, err := platform.SpawnDetached(s.Exe, argv, s.Env, extra); err != nil {
		failSpawn(s.Dir, &rec, now())
		return Record{}, err
	}
	return rec, nil
}

// secretPipe writes secret into a fresh pipe (it fits the kernel buffer),
// closes the write end and returns the read end.
func secretPipe(secret []byte) (*os.File, error) {
	if len(secret) == 0 || len(secret) > MaxSecretBytes {
		return nil, errors.New("secret size")
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	_, err = w.Write(secret)
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// ReadSecretFD reads the secret pipe inherited as fd (runner side) and
// closes it at once, before anything else can fork. Only a pipe is
// accepted; the caller clears the returned slice when done.
func ReadSecretFD(fd uintptr) ([]byte, error) {
	f := os.NewFile(fd, "secret")
	if f == nil {
		return nil, errors.New("secret fd invalid")
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		return nil, errors.New("secret fd is not a pipe")
	}
	buf := make([]byte, MaxSecretBytes+1)
	n := 0
	for n < len(buf) {
		m, err := f.Read(buf[n:])
		n += m
		if err != nil || m == 0 {
			break
		}
	}
	if n == 0 || n > MaxSecretBytes {
		clear(buf)
		return nil, errors.New("secret size")
	}
	out := append([]byte(nil), buf[:n]...)
	clear(buf)
	return out, nil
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
