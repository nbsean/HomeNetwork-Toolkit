//go:build linux

package task

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

type fixture struct {
	base, dir, backups string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	base := t.TempDir()
	f := &fixture{base: base, dir: filepath.Join(base, "run"), backups: filepath.Join(base, "backups")}
	if err := os.MkdirAll(f.backups, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.backups, "pending"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) start(t *testing.T, behavior string, extra ...string) Record {
	t.Helper()
	return f.startAction(t, "probe", behavior, extra...)
}

func (f *fixture) startAction(t *testing.T, action, behavior string, extra ...string) Record {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "TASK_TEST_DIR="+f.dir, "TASK_TEST_BEHAVIOR="+behavior, "HOMENET_BACKUP_DIR="+f.backups)
	rec, err := Start(StartSpec{Dir: f.dir, Action: action, Exe: exe, Env: append(env, extra...)})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	return rec
}

func (f *fixture) wait(t *testing.T, id string, ok func(Status) bool) Status {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := Get(f.dir, id); err == nil && ok(st) {
			return st
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, err := Get(f.dir, id)
	t.Fatalf("timeout waiting on %s: %+v %v", id, st, err)
	return Status{}
}

func final(s Status) bool { return s.State != Queued && s.State != Running }

func (f *fixture) waitLockFree(t *testing.T) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if l, err := platformTryLock(f.dir); err == nil {
			l()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("task.lock never released")
}

func TestTaskIDFormat(t *testing.T) {
	id, err := newID(time.Date(2026, 11, 28, 1, 2, 3, 0, time.UTC))
	if err != nil || !ValidID(id) || !strings.HasPrefix(id, "t-20261128T010203Z-") {
		t.Fatalf("bad id %q %v", id, err)
	}
	for _, bad := range []string{"", "t-20261128T010203Z-ABCDEF12", "t-20261128T010203Z-abc", "../t-20261128T010203Z-aaaaaaaa", "t-20261128T010203Z-aaaaaaaa\n"} {
		if ValidID(bad) {
			t.Errorf("ValidID(%q) = true", bad)
		}
	}
}

func TestStartRunSucceedsAndReleasesLock(t *testing.T) {
	f := newFixture(t)
	rec := f.start(t, "params")
	if rec.State != Queued || rec.AcceptedAt == "" || rec.DeadlineSeconds != 60 {
		t.Fatalf("start record: %+v", rec)
	}
	st := f.wait(t, rec.TaskID, final)
	if st.State != Succeeded || st.ExitCode == nil || *st.ExitCode != 0 || st.RunnerPID == 0 || st.RunnerStart == "" {
		t.Fatalf("final: %+v", st)
	}
	f.waitLockFree(t)
	fi, err := os.Stat(recPath(f.dir, rec.TaskID))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("task file mode: %v %v", fi, err)
	}
	for _, d := range []string{f.dir, tasksDir(f.dir)} {
		if di, _ := os.Stat(d); di.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode %v", d, di.Mode().Perm())
		}
	}
}

func TestStartBusyWhileTaskActive(t *testing.T) {
	f := newFixture(t)
	rec := f.start(t, "sleep")
	f.wait(t, rec.TaskID, func(s Status) bool { return s.State == Running })
	exe, _ := os.Executable()
	if _, err := Start(StartSpec{Dir: f.dir, Action: "apply", Exe: exe}); !errors.Is(err, ErrBusy) {
		t.Fatalf("second Start = %v, want ErrBusy", err)
	}
	ents, _ := os.ReadDir(tasksDir(f.dir))
	if len(ents) != 1 {
		t.Fatalf("BUSY must not write a task file: %d files", len(ents))
	}
	killRunner(t, f, rec.TaskID)
}

func killRunner(t *testing.T, f *fixture, id string) Status {
	t.Helper()
	st := f.wait(t, id, func(s Status) bool { return s.State == Running && s.RunnerPID > 0 })
	p, err := os.FindProcess(st.RunnerPID)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Kill() // SIGKILL
	return st
}

func TestStaleAfterKill9NotRewritten(t *testing.T) {
	f := newFixture(t)
	rec := f.start(t, "sleep")
	killRunner(t, f, rec.TaskID)
	st := f.wait(t, rec.TaskID, func(s Status) bool { return s.Stale })
	if st.State == Succeeded || st.State != Running {
		t.Fatalf("stale task state = %s", st.State)
	}
	before, _ := os.ReadFile(recPath(f.dir, rec.TaskID))
	fi1, _ := os.Stat(recPath(f.dir, rec.TaskID))
	for i := 0; i < 3; i++ {
		if s, _ := Get(f.dir, rec.TaskID); !s.Stale {
			t.Fatal("stale must persist")
		}
	}
	after, _ := os.ReadFile(recPath(f.dir, rec.TaskID))
	fi2, _ := os.Stat(recPath(f.dir, rec.TaskID))
	if string(before) != string(after) || !fi1.ModTime().Equal(fi2.ModTime()) {
		t.Fatal("Get rewrote the task file")
	}
	if strings.Contains(string(after), `"stale"`) {
		t.Fatal("stale must not be persisted")
	}
	f.waitLockFree(t) // kernel released the dead runner's flock
}

func TestDeadlineTimedOut(t *testing.T) {
	f := newFixture(t)
	rec := f.start(t, "sleep", "TASK_TEST_DEADLINE_MS=300")
	st := f.wait(t, rec.TaskID, final)
	if st.State != TimedOut || st.ResultCode != "E_TIMEOUT" {
		t.Fatalf("want timed_out: %+v", st)
	}
}

func TestExitCodeStateMapping(t *testing.T) {
	cases := map[string]State{"exit2": Recovered, "exit3": RecoveryFailed, "panic": Failed, "canary": Failed}
	for beh, want := range cases {
		f := newFixture(t)
		rec := f.start(t, beh)
		if st := f.wait(t, rec.TaskID, final); st.State != want {
			t.Errorf("%s: state %s want %s", beh, st.State, want)
		}
		f.waitLockFree(t)
	}
	if StateForExit(0) != Succeeded || StateForExit(1) != Failed || StateForExit(130) != Failed {
		t.Fatal("StateForExit")
	}
}

func TestCanaryZeroHitsInTaskFileAndLogTail(t *testing.T) {
	f := newFixture(t)
	rec := f.start(t, "canary")
	st := f.wait(t, rec.TaskID, final)
	raw, _ := os.ReadFile(recPath(f.dir, rec.TaskID))
	view := strings.Join(st.LogTail, "\n") + st.Reason + st.ResultCode
	for _, c := range []string{canaryPW, canaryPAT, canaryURL} {
		if strings.Contains(string(raw), c) || strings.Contains(view, c) {
			t.Fatalf("canary %q leaked:\n%s", c, raw)
		}
	}
	if len(st.LogTail) != 4 || !strings.Contains(string(raw), "[REDACTED]") {
		t.Fatalf("log_tail: %q", st.LogTail)
	}
}

func TestLogTailBounds(t *testing.T) {
	f := newFixture(t)
	rec := f.start(t, "many")
	st := f.wait(t, rec.TaskID, final)
	if len(st.LogTail) != MaxLogLines || !strings.HasPrefix(st.LogTail[0], "line-30") || st.GenerationID != "gen-1" {
		t.Fatalf("tail: %d %q", len(st.LogTail), st.LogTail[0])
	}
	for _, l := range st.LogTail {
		if len(l) > MaxLogLineBytes {
			t.Fatalf("line %d bytes", len(l))
		}
	}
}

func TestGCKeepsAtMost16OnlyOnStart(t *testing.T) {
	f := newFixture(t)
	if err := prepareDir(f.dir); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		r := Record{SchemaVersion: 1, TaskID: "t-20200101T0000" + twoDigits(i) + "Z-0000000a", Action: "probe", State: Succeeded, LogTail: []string{}}
		if err := writeRecord(f.dir, &r); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Get(f.dir, "t-20200101T000000Z-0000000a"); err != nil {
		t.Fatalf("Get must not GC: %v", err)
	}
	if n := countTasks(t, f); n != 20 {
		t.Fatalf("Get/write must not GC: %d", n)
	}
	rec := f.start(t, "params")
	f.wait(t, rec.TaskID, final)
	if n := countTasks(t, f); n != MaxTasks {
		t.Fatalf("after Start: %d task files, want %d", n, MaxTasks)
	}
	if _, err := Get(f.dir, "t-20200101T000000Z-0000000a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("oldest must be collected: %v", err)
	}
}

func twoDigits(i int) string { return string(rune('0'+i/10)) + string(rune('0'+i%10)) }

func countTasks(t *testing.T, f *fixture) int {
	ents, err := os.ReadDir(tasksDir(f.dir))
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

func TestRunnerStdioIsDevNull(t *testing.T) {
	f := newFixture(t)
	rec := f.start(t, "stdio")
	st := f.wait(t, rec.TaskID, final)
	want := []string{"fd0=/dev/null", "fd1=/dev/null", "fd2=/dev/null"}
	if strings.Join(st.LogTail, ",") != strings.Join(want, ",") {
		t.Fatalf("runner stdio: %q", st.LogTail)
	}
}

func TestAdoptionFailureLeavesTaskFileUntouched(t *testing.T) {
	f := newFixture(t)
	other := filepath.Join(f.base, "other")
	rec := f.start(t, "params", "TASK_TEST_DIR="+other) // runner checks the wrong lock path
	path := recPath(f.dir, rec.TaskID)
	before, _ := os.ReadFile(path)
	time.Sleep(1 * time.Second)
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || !strings.Contains(string(after), `"state":"queued"`) {
		t.Fatalf("rejected runner modified the task file:\n%s", after)
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Fatal("rejected runner created files")
	}
	f.waitLockFree(t)
	st := f.wait(t, rec.TaskID, func(s Status) bool { return s.Stale })
	if st.State != Queued {
		t.Fatalf("state %s", st.State)
	}
}

func TestNoWritesOutsideRunDir(t *testing.T) {
	f := newFixture(t)
	before := snapshotTree(t, f.backups)
	rec := f.start(t, "canary")
	f.wait(t, rec.TaskID, final)
	f.waitLockFree(t)
	if after := snapshotTree(t, f.backups); after != before {
		t.Fatalf("BACKUP_DIR changed:\n%s\n---\n%s", before, after)
	}
	ents, _ := os.ReadDir(f.base)
	for _, e := range ents {
		if e.Name() != "run" && e.Name() != "backups" {
			t.Fatalf("unexpected write %s", e.Name())
		}
	}
}

func snapshotTree(t *testing.T, root string) string {
	var b strings.Builder
	_ = filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil {
			data, _ := os.ReadFile(p)
			b.WriteString(p + " " + fi.Mode().String() + " " + fi.ModTime().String() + " " + string(data) + "\n")
		}
		return nil
	})
	return b.String()
}

// TestStarterStdoutEOFNotHeldByRunner is the P0 check: the starter (rpcd
// stand-in) exits and its stdout reader gets EOF at once, although the
// detached runner keeps running for 30 s.
func TestStarterStdoutEOFNotHeldByRunner(t *testing.T) {
	f := newFixture(t)
	exe, _ := os.Executable()
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), "TASK_TEST_STARTER=1", "TASK_TEST_DIR="+f.dir, "TASK_TEST_BEHAVIOR=sleep")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = nil
	t0 := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var lines []string
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	_ = cmd.Wait()
	if el := time.Since(t0); el > 3*time.Second {
		t.Fatalf("stdout EOF took %v (runner held the pipe)", el)
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "task_id") {
		t.Fatalf("starter output %q", lines)
	}
	id := strings.Split(lines[0], `"`)[3]
	st := f.wait(t, id, func(s Status) bool { return s.State == Running })
	if st.Stale {
		t.Fatal("runner must still be alive after starter EOF")
	}
	killRunner(t, f, id)
}

func platformTryLock(dir string) (func(), error) {
	l, err := platform.TryLockFile(lockPath(dir))
	if err != nil {
		return nil, err
	}
	return func() { l.Close() }, nil
}

// A probe is settled as timed_out right at its deadline (no wind-down).
func TestProbeTimeoutNoWindDown(t *testing.T) {
	f := newFixture(t)
	t0 := time.Now()
	rec := f.start(t, "deaf", "TASK_TEST_DEADLINE_MS=300", "TASK_TEST_EXTRA_LOCK="+filepath.Join(f.base, "engine.lock"))
	st := f.wait(t, rec.TaskID, final)
	if st.State != TimedOut || st.Reason != "deadline_exceeded" || time.Since(t0) > 5*time.Second {
		t.Fatalf("probe timeout: %+v after %v", st, time.Since(t0))
	}
	f.waitLockFree(t)
}

// An apply that ignores cancellation: the wind-down cap ends the wait, the
// state is timed_out, and the runner exits so both the task lock and the
// action's own (engine-lock stand-in) flock are released.
func TestUnresponsiveActionWindDownCapReleasesLocks(t *testing.T) {
	f := newFixture(t)
	engineLock := filepath.Join(f.base, "engine.lock")
	mark := filepath.Join(f.base, "exited")
	rec := f.startAction(t, "apply", "deaf", "TASK_TEST_DEADLINE_MS=300", "TASK_TEST_WINDDOWN_MS=700",
		"TASK_TEST_EXTRA_LOCK="+engineLock, "TASK_TEST_EXIT_MARK="+mark)
	f.wait(t, rec.TaskID, func(s Status) bool { return s.State == Running })
	t0 := time.Now()
	st := f.wait(t, rec.TaskID, final)
	if st.State != TimedOut || !strings.Contains(st.Reason, "wind_down_cap_reached") {
		t.Fatalf("want capped timed_out: %+v", st)
	}
	if el := time.Since(t0); el > 5*time.Second {
		t.Fatalf("cap not enforced: %v", el)
	}
	f.waitLockFree(t)
	for i := 0; i < 250; i++ {
		if l, err := platform.TryLockFile(engineLock); err == nil {
			l.Close()
			if _, err := os.Stat(mark); err != nil {
				t.Fatal("runner did not exit")
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("action flock still held after the runner settled")
}

// A writing action that winds down within the cap keeps timed_out but
// records its real outcome in reason.
func TestWindDownKeepsActionOutcomeInReason(t *testing.T) {
	f := newFixture(t)
	rec := f.startAction(t, "apply", "slowstop", "TASK_TEST_DEADLINE_MS=300", "TASK_TEST_WINDDOWN_MS=5000")
	st := f.wait(t, rec.TaskID, final)
	if st.State != TimedOut || st.Reason != "deadline_exceeded;action_exit=2,action_result=APPLY_FAILED_RESTORED" || st.ExitCode == nil || *st.ExitCode != 2 {
		t.Fatalf("wind-down outcome: %+v", st)
	}
}

func TestWindDownTable(t *testing.T) {
	if _, w, ok := lookupLimits("probe"); !ok || w != 0 || windDownCap != 90*time.Second {
		t.Fatal("probe must not wind down; cap is 90 s")
	}
	for _, a := range []string{"sync", "apply", "rollback"} {
		if _, w, ok := lookupLimits(a); !ok || w != windDownCap {
			t.Fatalf("%s wind-down %v", a, w)
		}
	}
}

// queued-state task_status latency (bounded /proc scan, zero forks).
func TestQueuedStatusLatency(t *testing.T) {
	f := newFixture(t)
	if err := prepareDir(f.dir); err != nil {
		t.Fatal(err)
	}
	r := Record{SchemaVersion: 1, TaskID: "t-20200101T000000Z-0000000b", Action: "probe", State: Queued,
		AcceptedAt: "2020-01-01T00:00:00Z", LogTail: []string{}}
	if err := writeRecord(f.dir, &r); err != nil {
		t.Fatal(err)
	}
	var worst time.Duration
	for i := 0; i < 30; i++ {
		t0 := time.Now()
		st, err := Get(f.dir, r.TaskID)
		if el := time.Since(t0); el > worst {
			worst = el
		}
		if err != nil || !st.Stale {
			t.Fatalf("orphan queued must be stale: %+v %v", st, err)
		}
	}
	t.Logf("task_status(queued, /proc scan) worst of 30: %v", worst)
	if worst > 50*time.Millisecond {
		t.Errorf("queued status took %v", worst)
	}
}

// The adopted task.lock fd must be close-on-exec so children of the runner
// (curl, init scripts, daemons they spawn) never inherit the task slot.
func TestAdoptedLockFDIsCloseOnExec(t *testing.T) {
	f := newFixture(t)
	rec := f.start(t, "fdflags")
	st := f.wait(t, rec.TaskID, final)
	if len(st.LogTail) != 1 {
		t.Fatalf("fdinfo flags: %q", st.LogTail)
	}
	flags, err := strconv.ParseUint(st.LogTail[0], 8, 64)
	if err != nil || flags&0o2000000 == 0 {
		t.Fatalf("fd 3 flags %q lack O_CLOEXEC", st.LogTail[0])
	}
}
