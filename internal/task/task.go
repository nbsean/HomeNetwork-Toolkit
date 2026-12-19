// Package task is the P2 asynchronous task layer (blueprint §2.2, §2.3,
// §2.5). It owns the task slot lock ($HOMENET_RUN_DIR/task.lock), the task
// files (tasks/<task_id>.json), the detached runner spawn, status reads and
// GC. It has no business knowledge: the work is an injected Action closure
// assembled by surface in the __task-run process. It imports only platform
// and redact, and never writes outside the run directory it is given.
package task

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
)

// State is the frozen §2.5 task state.
type State string

const (
	Queued         State = "queued"
	Running        State = "running"
	Succeeded      State = "succeeded"
	Failed         State = "failed"
	Recovered      State = "recovered"
	RecoveryFailed State = "recovery_failed"
	TimedOut       State = "timed_out"
)

// Result is the frozen §2.5 action result. Data (B4, Contract v2) is the
// optional structured result shown as task_status "result": closed tokens,
// counts and names only, built from []any / map[string]any so every string
// is re-redacted on write and read.
type Result struct {
	ExitCode                         int
	ResultCode, Reason, GenerationID string
	Data                             map[string]any
}

// Action is the frozen §2.5 injected work closure.
type Action func(ctx context.Context, log io.Writer) Result

// Limits (blueprint §2.2 / §2.3).
const (
	SchemaVersion   = 1
	MaxTasks        = 16
	MaxLogLines     = 20
	MaxLogLineBytes = 256
	maxRecordBytes  = 64 << 10
)

var (
	ErrBusy          = errors.New("another task is active")
	ErrNotFound      = errors.New("task not found")
	ErrInvalidID     = errors.New("invalid task_id")
	ErrUnknownAction = errors.New("unknown task action")
)

// windDownCap bounds the extra time for a cancelled transaction to finish
// recovery, for example restoring a snapshot. There is no environment override.
const windDownCap = 90 * time.Second

// The §2.2 deadline and post-cancellation allowance belong to the same
// action. Only tasks that may need to recover live router state get extra time.
var actionLimits = [...]struct {
	action             string
	deadline, windDown time.Duration
}{
	{"probe", 60 * time.Second, 0},
	{"sync", 180 * time.Second, windDownCap},
	{"apply", 300 * time.Second, windDownCap},
	{"rollback", 240 * time.Second, windDownCap},
	// Nezha operations run remotely or update the router's cache atomically.
	{"nezha_pull", 90 * time.Second, 0},
	{"vps_renew", 300 * time.Second, 0},
	{"vps_discover", 300 * time.Second, 0},
	{"vps_nodes", 300 * time.Second, 0},
	// Adoption includes backup, sync, apply and possible undo. Restore restarts once.
	{"adopt", 540 * time.Second, windDownCap},
	{"adopt_restore", 240 * time.Second, windDownCap},
	// The core replaces its own files after two 140 s downloads or one 90 s download.
	{"data_refresh", 330 * time.Second, 0},
	{"sub_update", 150 * time.Second, 0},
	{"access_install", 300 * time.Second, windDownCap},
}

func lookupLimits(action string) (deadline, windDown time.Duration, ok bool) {
	for _, limit := range actionLimits {
		if limit.action == action {
			return limit.deadline, limit.windDown, true
		}
	}
	return 0, 0, false
}

// Deadline returns the ceiling for an action label.
func Deadline(action string) (time.Duration, bool) {
	d, _, ok := lookupLimits(action)
	return d, ok
}

var reTaskID = regexp.MustCompile(`^t-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

// ValidID reports whether id matches ^t-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$.
func ValidID(id string) bool { return reTaskID.MatchString(id) }

func newID(now time.Time) (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "t-" + now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:]), nil
}

// Record is the task file (0600, tmp→fsync→rename).
type Record struct {
	ListStageMS     []int64           `json:"list_stage_ms,omitempty"`
	SchemaVersion   int               `json:"schema_version"`
	TaskID          string            `json:"task_id"`
	Action          string            `json:"action"`
	State           State             `json:"state"`
	AcceptedAt      string            `json:"accepted_at"`
	StartedAt       string            `json:"started_at,omitempty"`
	FinishedAt      string            `json:"finished_at,omitempty"`
	DeadlineSeconds int               `json:"deadline_seconds"`
	Params          map[string]string `json:"params,omitempty"`
	RunnerPID       int               `json:"runner_pid,omitempty"`
	RunnerStart     string            `json:"runner_start,omitempty"`
	ExitCode        *int              `json:"exit_code,omitempty"`
	ResultCode      string            `json:"result_code,omitempty"`
	Reason          string            `json:"reason,omitempty"`
	GenerationID    string            `json:"generation_id,omitempty"`
	LogTail         []string          `json:"log_tail"`
	Result          map[string]any    `json:"result,omitempty"`
}

func lockPath(dir string) string    { return filepath.Join(dir, "task.lock") }
func tasksDir(dir string) string    { return filepath.Join(dir, "tasks") }
func recPath(dir, id string) string { return filepath.Join(tasksDir(dir), id+".json") }
func stamp(t time.Time) string      { return t.UTC().Format("2006-01-02T15:04:05Z") }
func field(s string) string         { return redact.StripCRLF(redact.String(s)) }

// sanitize applies the I2 field rule to every string and the I5 line rule
// plus the §2.2 size limits to log_tail. It runs on every write and read.
func (r *Record) sanitize() {
	r.ResultCode, r.Reason, r.GenerationID = field(r.ResultCode), field(r.Reason), field(r.GenerationID)
	for k, v := range r.Params {
		r.Params[k] = field(v)
	}
	r.LogTail = clampTail(r.LogTail)
	cleanAny(r.Result)
}

// cleanAny applies the field rule to every string inside v, in place.
func cleanAny(v any) any {
	switch x := v.(type) {
	case string:
		return field(x)
	case []any:
		for i := range x {
			x[i] = cleanAny(x[i])
		}
	case map[string]any:
		for k := range x {
			x[k] = cleanAny(x[k])
		}
	}
	return v
}

func clampTail(lines []string) []string {
	if len(lines) > MaxLogLines {
		lines = lines[len(lines)-MaxLogLines:]
	}
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, truncateBytes(redact.Line(l), MaxLogLineBytes))
	}
	return out
}

// truncateBytes cuts s to at most n bytes on a UTF-8 boundary.
func truncateBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func writeRecord(dir string, r *Record) error {
	r.sanitize()
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return platform.WriteFileAtomic(recPath(dir, r.TaskID), append(b, '\n'), 0o600)
}

func readRecord(path string) (Record, error) {
	var r Record
	f, err := os.Open(path)
	if err != nil {
		return r, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRecordBytes+1))
	if err != nil {
		return r, err
	}
	if len(b) > maxRecordBytes {
		return r, errors.New("task file too large")
	}
	err = json.Unmarshal(b, &r)
	return r, err
}
