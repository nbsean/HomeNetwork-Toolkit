// SPDX-License-Identifier: GPL-3.0-or-later

package intent

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// A healthy configuration needs no lock, writes, daemon or timer. Concurrent
// Web requests can arrive together immediately after a writer died.
func Recover(dir string) error {
	for i := 0; platform.PairPending(dir); i++ {
		if fi, e := os.Lstat(dir); e != nil || !fi.IsDir() {
			return platform.ErrPair
		}
		release, err := Lock(dir)
		if err == nil {
			release()
			return nil
		}
		if !errors.Is(err, platform.ErrLocked) || i == 8 {
			return err
		}
		time.Sleep(15 * time.Millisecond)
	}
	return nil
}

func recoveryNotice() string { return filepath.Join(platform.TaskRunDir(), "cfg-recovery") }

func RecoveryNotice() string {
	raw, _ := platform.ReadRegularFile(recoveryNotice(), 32)
	switch string(raw) {
	case "restored", "committed", "discarded":
		return string(raw)
	}
	return ""
}

// Keep only a fixed, non-sensitive outcome in volatile storage. Never
// redirect a custom configuration's notices to a live router's run dir.
func recoverLocked(dir string) error {
	if !platform.PairPending(dir) {
		return nil
	}
	result, err := platform.RecoverPair(dir)
	if err != nil {
		return platform.ErrPair
	}
	if result != "" && (dir == "/etc/homenet" || os.Getenv("HOMENET_RUN_DIR") != "") {
		run := platform.TaskRunDir()
		if platform.EnsurePrivateDir(run) == nil {
			_ = platform.WritePrivateFile(recoveryNotice(), []byte(result))
		}
	}
	return nil
}

// Readers stay lock-free in normal operation. Reject a view if a concurrent
// publication changed the vault inode or left a pending journal.
func ReadFence(dir string) (func() bool, error) {
	if err := Recover(dir); err != nil {
		return nil, err
	}
	path := vault.Path(dir)
	before, e := os.Lstat(path)
	return func() bool {
		after, err := os.Lstat(path)
		return !platform.PairPending(dir) && ((os.IsNotExist(e) && os.IsNotExist(err)) || (e == nil && err == nil && os.SameFile(before, after)))
	}, nil
}
