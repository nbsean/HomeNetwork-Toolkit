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
// owns a separate lock in the run directory. The lock is released when the runner exits.
var actionLockNames = map[string]string{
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
