// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"context"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/txn"
)

// v1.6.0 PR D: adoption apply / restore runner helpers (the task runner and
// the native CLI share them; this file may import txn).

// adoptRequest gathers what the adoption apply needs (shared by the task
// runner and the CLI); the confirm is filled in by the caller.
func adoptRequest() (txn.AdoptReq, string) {
	in, code := readAdoptInput("")
	if code != "" {
		return txn.AdoptReq{}, code
	}
	return txn.AdoptReq{Input: in, SourcePath: in.UCI["config_path"], CachePaths: compiler.ProviderPaths(in.Config, in.Running, false),
		Overwrite: adoptEnv("HOMENET_OC_OVERWRITE", "/etc/openclash/custom/openclash_custom_overwrite.sh")}, ""
}

// runAdopt runs the adoption (confirm set) or the restore (confirm "").
func runAdopt(ctx context.Context, e *txn.Engine, confirm string) int {
	if confirm == "" {
		return e.AdoptRestore(ctx)
	}
	req, code := adoptRequest()
	if code != "" {
		e.Err("无法读取当前 OpenClash 配置（" + code + "），未做任何修改")
		return 1
	}
	req.Confirm = confirm
	return e.Adopt(ctx, req)
}

// cliAdoptRun is `homenet adopt apply --confirm <hex>` / `adopt restore`.
func cliAdoptRun(c *cli, confirm string, window bool) int {
	e := c.newEngine()
	defer e.Close()
	e.WindowConfirmed = window
	rc := runAdopt(context.Background(), e, confirm)
	if r := e.AdoptReason(); r != "" {
		c.log("adopt_reason: " + r)
	}
	return rc
}
