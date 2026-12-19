// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/task"
)

func (h *accessHost) handle() string { return filepath.Join(h.tmp, "access-install.id") }

func (h *accessHost) start(q map[string]any) map[string]any {
	revision, _ := q["revision"].(string)
	if len(q) != 3 || q["confirm"] != true || revision == "" {
		return cfgErr(codeInvalidParam)
	}
	pkg, reason := h.selected()
	if reason != "" {
		return missingAccess(reason)
	}
	if revision != pkg.digest {
		return cfgErr(codeConflict)
	}
	if reason = h.resources(pkg); reason != "" {
		return missingAccess(reason)
	}
	paths := platform.LoadPaths()
	if exists(paths.Pending) || exists(paths.TXState) {
		return cfgErr("E_PENDING_TX")
	}
	exe, err := os.Executable()
	if err != nil {
		return cfgErr(codeInternal)
	}
	_, err = task.Start(task.StartSpec{Dir: h.tmp, Exe: exe, Env: os.Environ(), Action: "access_install",
		Params: map[string]string{"revision": revision}, Queued: func(id string) error {
			return platform.WriteFileAtomic(h.handle(), []byte(id), 0600)
		}})
	if errors.Is(err, task.ErrBusy) {
		return cfgErr(codeBusy)
	}
	if err != nil {
		return cfgErr(codeInternal)
	}
	return installing("prepare")
}

func installing(stage string) map[string]any {
	return map[string]any{"state": "installing", "stage": stage}
}

// Query the existing runner only while the dialog is open. Never enqueue
// an install or a retry on refresh, reconnect or restart.
func (h accessHost) manage(q map[string]any) map[string]any {
	ctx, stop := context.WithTimeout(h.ctx, 9*time.Second)
	defer stop()
	h.ctx = ctx
	query := q["action"] == "status" || q["action"] == "inspect"
	previous := ""
	if id, err := platform.ReadRegularFile(h.handle(), 64); err == nil {
		if t, e := task.Get(h.tmp, string(id)); e == nil && t.Action == "access_install" {
			switch {
			case t.Stale || t.State == task.TimedOut:
				previous = "interrupted"
			case t.State == task.Queued || t.State == task.Running:
				if !query {
					return cfgErr(codeBusy)
				}
				stage := "prepare"
				if n := len(t.LogTail); n > 0 {
					switch s := t.LogTail[n-1]; s {
					case "direct", "proxy", "check", "install", "verify":
						stage = s
					}
				}
				return installing(stage)
			case t.State == task.Failed:
				previous = "interrupted"
				switch t.Reason {
				case "memory", "space", "preflight", "download", "checksum", "busy", "package", "verify", "conflict":
					previous = t.Reason
				}
			}
		}
	}
	if _, err := os.Lstat(h.pending()); !os.IsNotExist(err) {
		release, e := intent.Lock(h.etc)
		if e != nil {
			return missingAccess("busy")
		}
		reason := h.reconcile()
		if reason == "" {
			if err := os.Remove(h.pending()); err != nil && !os.IsNotExist(err) {
				reason = "verify"
			}
		}
		if reason == "" {
			_ = os.Remove(h.path())
		}
		release()
		if reason != "" && reason != "interrupted" {
			return missingAccess(reason)
		}
		// An empty target may still have an older checkpoint. Prefer the
		// latest explicit failure (download, checksum, preflight, etc.).
		if reason == "interrupted" && previous == "" {
			previous = reason
		}
	}
	if st, err := os.Lstat(h.bin); !os.IsNotExist(err) {
		if installedExecutable(st, err) && accessPins != "" {
			pkg, reason := h.selected()
			if reason != "" {
				return missingAccess(reason)
			}
			v, a := h.installed("homenet-access")
			if v == "" || !installedExecutable(os.Lstat(h.init)) {
				return missingAccess("verify")
			}
			if v != pkg.version || a != pkg.arch {
				return missingAccess("version")
			}
		}
		if !installedExecutable(st, err) {
			return missingAccess("existing")
		}
		if q["action"] == "install" {
			return cfgErr(codeConflict)
		}
		return nil
	}
	if q["action"] == "install" {
		return h.start(q)
	}
	if !query {
		return cfgErr(codeInvalidParam)
	}
	pkg, reason := h.plan()
	if reason != "" {
		return missingAccess(reason)
	}
	return map[string]any{"state": "missing", "install_version": pkg.version, "install_arch": pkg.arch, "revision": pkg.digest, "install_error": previous}
}
