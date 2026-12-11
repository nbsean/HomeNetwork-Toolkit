package task

import (
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
)

// Resolver maps a task file's action label and params to the business
// closure. It is supplied by surface in the __task-run process.
type Resolver func(action string, params map[string]string) (Action, bool)

// Runner exit codes (process exit of __task-run; never user-visible).
const (
	RunnerOK       = 0
	RunnerRejected = 1 // lock adoption or task file check failed: nothing written
)

// windDownCap is the longest the runner waits, after cancelling a writing
// action at its deadline, for it to wind down (e.g. txn recovery restoring a
// snapshot must not be cut in half). Not adjustable via the environment.
const windDownCap = 90 * time.Second

// windDown is the per-action wind-down allowance (design decision): probe
// writes nothing live, so it is settled immediately; sync/apply/rollback get
// windDownCap. A package variable only so in-package tests can shrink it.
var windDown = map[string]time.Duration{
	"probe":    0,
	"sync":     windDownCap,
	"apply":    windDownCap,
	"rollback": windDownCap,
	// T-C V2-4: like probe, the pull writes nothing live (only its own
	// atomic cache files), so it is settled at the deadline.
	"nezha_pull": 0,
	// T-C V2-5: the deploy writes nothing live on the router (cache files,
	// and under auto_import the .cfg.lock-held secrets/intent writes, each
	// atomic); settled at the deadline like the pull.

	// B3b: the renew writes nothing on the router either.
	"vps_renew": 0,
	// v2.2.0: the discovery writes nothing on the router but its cache file.
	"vps_discover": 0,
	// v2.3.0: node operations change the VPS only; the router copy of a removed node is a cfg write.
	"vps_nodes": 0,
	// v1.6.0 PR D: adoption writes live state like apply.
	"adopt":         windDownCap,
	"adopt_restore": windDownCap,
	// v2.0.0: the core replaces its data files itself; nothing to wind down.
	"data_refresh": 0,
	// v2.1.3: the core replaces the provider's nodes itself; nothing to wind down.
	"sub_update": 0,
}

// progressEvery is how often a running task file is refreshed with log_tail.
const progressEvery = 2 * time.Second

// RunSpec is the runner side of one task.
type RunSpec struct {
	Dir     string
	TaskID  string
	LockFD  uintptr // normally LockFD (3)
	Resolve Resolver
	Now     func() time.Time
	// Deadline overrides the per-action ceiling (tests only; surface never
	// sets it and nothing reads it from the environment).
	Deadline time.Duration
}

// Run is the __task-run body. It first adopts the inherited task.lock fd
// with the three hard checks of platform.AdoptLockFD; on failure it exits
// without touching the task file. It then requires the task file to be
// queued, marks it running, executes the action under the deadline and
// writes the final state.
func Run(s RunSpec) int {
	if !ValidID(s.TaskID) {
		return RunnerRejected
	}
	lock, err := platform.AdoptLockFD(s.LockFD, lockPath(s.Dir))
	if err != nil {
		return RunnerRejected
	}
	defer lock.Close()
	rec, err := readRecord(recPath(s.Dir, s.TaskID))
	if err != nil || rec.State != Queued || rec.TaskID != s.TaskID {
		return RunnerRejected
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	r := &runner{dir: s.Dir, rec: rec, now: now}
	if err := r.markRunning(); err != nil {
		return RunnerRejected
	}
	act, ok := s.Resolve(rec.Action, rec.Params)
	if !ok {
		r.finish(Failed, Result{ExitCode: 1, ResultCode: "E_INVALID_PARAM", Reason: "unknown_action"})
		return RunnerOK
	}
	dl := time.Duration(rec.DeadlineSeconds) * time.Second
	if s.Deadline > 0 {
		dl = s.Deadline
	}
	r.execute(act, dl)
	return RunnerOK
}

type progressKey struct{}

// BeginListStage records only the fixed stage position and its elapsed time.
func BeginListStage(ctx context.Context, stage int) {
	r, ok := ctx.Value(progressKey{}).(*runner)
	if !ok {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done || stage != len(r.rec.ListStageMS)+1 || stage > 4 {
		return
	}
	r.updateStageTime()
	r.stageStart = time.Now()
	r.rec.ListStageMS = append(r.rec.ListStageMS, 0)
	_ = writeRecord(r.dir, &r.rec)
}

func (r *runner) updateStageTime() {
	if n := len(r.rec.ListStageMS); n > 0 {
		r.rec.ListStageMS[n-1] = time.Since(r.stageStart).Milliseconds()
	}
}

type runner struct {
	stageStart time.Time
	mu         sync.Mutex
	dir        string
	rec        Record
	now        func() time.Time
	tail       []string
	done       bool
}

func (r *runner) markRunning() error {
	pid, start, ok := platform.SelfStartTicks()
	if !ok {
		return errors.New("own /proc starttime unreadable")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rec.State, r.rec.StartedAt = Running, stamp(r.now())
	r.rec.RunnerPID, r.rec.RunnerStart = pid, start
	return writeRecord(r.dir, &r.rec)
}

// Write collects already line-redacted (I4) log lines into the bounded tail.
func (r *runner) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		r.tail = append(r.tail, truncateBytes(l, MaxLogLineBytes))
	}
	if len(r.tail) > MaxLogLines {
		r.tail = append([]string(nil), r.tail[len(r.tail)-MaxLogLines:]...)
	}
	return len(p), nil
}

func (r *runner) flushProgress() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return
	}
	r.updateStageTime()
	r.rec.LogTail = append([]string(nil), r.tail...)
	_ = writeRecord(r.dir, &r.rec)
}

type outcome struct {
	res      Result
	panicked bool
}

// execute runs act with a deadline context. The log writer handed to the
// action redacts each line (I4) before it reaches the tail.
func (r *runner) execute(act Action, dl time.Duration) {
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), progressKey{}, r), dl)
	defer cancel()
	lw := redact.NewWriter(r)
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				done <- outcome{panicked: true}
			}
		}()
		done <- outcome{res: act(ctx, lw)}
	}()
	tick := time.NewTicker(progressEvery)
	defer tick.Stop()
	for {
		select {
		case o := <-done:
			flushWriter(lw)
			if ctx.Err() == context.DeadlineExceeded {
				r.finish(TimedOut, timedOut(o))
				return
			}
			r.finishOutcome(o)
			return
		case <-ctx.Done():
			r.awaitAfterDeadline(done, lw, windDown[r.rec.Action])
			return
		case <-tick.C:
			r.flushProgress()
		}
	}
}

// awaitAfterDeadline waits at most grace for the cancelled action. The state
// is timed_out in every case; when the action does return in time, its real
// exit code and result code are kept as additional information in reason.
// If grace expires the runner settles timed_out and returns; Run then exits
// the process, so every lock the action holds (engine tx flock, task.lock)
// is released by the kernel with it.
func (r *runner) awaitAfterDeadline(done <-chan outcome, lw io.Writer, grace time.Duration) {
	if grace <= 0 {
		r.finish(TimedOut, Result{ExitCode: 1, ResultCode: "E_TIMEOUT", Reason: "deadline_exceeded"})
		return
	}
	t := time.NewTimer(grace)
	defer t.Stop()
	select {
	case o := <-done:
		flushWriter(lw)
		r.finish(TimedOut, timedOut(o))
	case <-t.C:
		r.finish(TimedOut, Result{ExitCode: 1, ResultCode: "E_TIMEOUT", Reason: "deadline_exceeded;wind_down_cap_reached"})
	}
}

// timedOut keeps the action's own outcome as reason detail.
func timedOut(o outcome) Result {
	res := o.res
	detail := "action_exit=" + strconv.Itoa(res.ExitCode)
	if o.panicked {
		detail = "action_panic"
	} else if res.ResultCode != "" {
		detail += ",action_result=" + res.ResultCode
	}
	res.ResultCode, res.Reason = "E_TIMEOUT", "deadline_exceeded;"+detail
	return res
}

func flushWriter(w io.Writer) {
	if f, ok := w.(interface{ Flush() error }); ok {
		_ = f.Flush()
	}
}

func (r *runner) finishOutcome(o outcome) {
	if o.panicked {
		r.finish(Failed, Result{ExitCode: 1, ResultCode: "E_INTERNAL", Reason: "action_panic"})
		return
	}
	r.finish(StateForExit(o.res.ExitCode), o.res)
}

// StateForExit maps the §2.1.2 process exit code contract to a final task
// state: 0 succeeded, 2 recovered (APPLY_FAILED_RESTORED), 3 recovery_failed
// (RESTORE_FAILED), anything else failed.
func StateForExit(code int) State {
	switch code {
	case 0:
		return Succeeded
	case 2:
		return Recovered
	case 3:
		return RecoveryFailed
	}
	return Failed
}

func (r *runner) finish(st State, res Result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.updateStageTime()
	r.done = true
	code := res.ExitCode
	r.rec.State, r.rec.FinishedAt, r.rec.ExitCode = st, stamp(r.now()), &code
	r.rec.ResultCode, r.rec.Reason, r.rec.GenerationID, r.rec.Result = res.ResultCode, res.Reason, res.GenerationID, res.Data
	r.rec.LogTail = append([]string(nil), r.tail...)
	_ = writeRecord(r.dir, &r.rec)
}
