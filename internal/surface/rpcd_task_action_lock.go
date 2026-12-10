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
// owns a separate lock in the run directory (deploy / cleanup / (B3)
// renew never share a lock name), held for the whole remote action. Since
// v3.0.0 the one-click deploy CLI (the only foreground VPS writer outside
// task.lock) is gone, so the router task runner is the only holder. A
// vps_cleanup task holds the cleanup lock; a runner that finds an action
// lock held
// settles the task as the action's FAILED result code with reason
// action_busy; the CLI answers E_BUSY. The locks are flock()s on 0600
// files; os.OpenFile sets O_CLOEXEC, so no child (curl) inherits them.

// actionLockNames maps a task action to its lock file. vps_renew (B3b,
// task_start_acme_renew) holds only its own lock: router tasks are already
// serialised by task.lock, and the VPS-side script serialises renew and
// cleanup itself; since S2-A every script upload is staged and renamed
// atomically, so a renewal never exposes a half-written script.
var actionLockNames = map[string]string{
	"vps_cleanup":  "vps-cleanup.lock",
	"vps_renew":    "vps-renew.lock",
	"vps_discover": "vps-discover.lock", // v2.2.0
	"vps_nodes":    "vps-nodes.lock",    // v2.3.0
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
