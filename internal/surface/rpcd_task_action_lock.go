// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Per-action locks (v1.3 B1). The task slot lock ($HOMENET_RUN_DIR/
// task.lock, internal/task) still serialises every task and alone decides
// E_BUSY for the task_start_* methods, unchanged. Each VPS action also
// owns a separate lock in the run directory, held for the whole remote
// action by both the __task-run runner and the foreground CLI
// (`homenet vps deploy`), so a CLI run and a task can never act on the
// VPSes at the same time, and deploy / cleanup / (B3) renew never share a
// lock name. A runner that finds its action lock held settles the task as
// the action's FAILED result code with reason action_busy; the CLI
// answers E_BUSY. The locks are flock()s on 0600 files; os.OpenFile sets
// O_CLOEXEC, so no child (curl) inherits them.

// actionLockNames maps a task action to its lock file. vps_renew is the B3
// model only: no method or runner uses it yet.
var actionLockNames = map[string]string{
	"vps_deploy":  "vps-deploy.lock",
	"vps_cleanup": "vps-cleanup.lock",
	"vps_renew":   "vps-renew.lock",
}

// reasonActionBusy is the task reason of a runner whose action lock is held.
const reasonActionBusy = "action_busy"

var errActionBusy = errors.New("action lock held")

// lockAction takes the action's lock (errActionBusy when held elsewhere).
// The caller closes the returned file to release it.
func lockAction(action string) (*os.File, error) {
	name, ok := actionLockNames[action]
	if !ok {
		return nil, errors.New("no action lock")
	}
	dir := platform.TaskRunDir()
	if err := platform.EnsurePrivateDir(dir); err != nil {
		return nil, err
	}
	f, err := platform.TryLockFile(filepath.Join(dir, name))
	if errors.Is(err, platform.ErrLocked) {
		return nil, errActionBusy
	}
	return f, err
}
