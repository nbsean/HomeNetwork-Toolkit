// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"context"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Preview is read-only. Only --apply can commit a fresh, locked plan.
func cmdTidy(c *cli, args []string) int {
	asJSON, apply := false, false // --json: the JSON report only
	for _, a := range args {
		switch a {
		case "--json":
			asJSON = true
		case "--apply":
			apply = true
		default:
			c.err("用法: homenet tidy [--json] [--apply]")
			return 1
		}
	}
	dir := cfgDir()
	slot, err := platform.LockHeavy(dir)
	if err != nil {
		return cliIntentError(c, codeBusy)
	}
	defer slot.Close()
	var pl compiler.TidyPlan
	var res map[string]any
	if apply {
		res = withVault(func(tx *cfgTx) map[string]any { return tidyPlan(tx, &pl, true) })
	} else {
		stable, err := intent.ReadFence(dir)
		if err != nil {
			return cliIntentError(c, "E_RECOVERY_REQUIRED")
		}
		st, code := loadVault(dir)
		if code != "" {
			return cliIntentError(c, code)
		}
		res = tidyPlan(&cfgTx{dir: dir, st: st}, &pl, false)
		if !stable() {
			return cliIntentError(c, codeBusy)
		}
	}
	if code, _ := res["code"].(string); code != "" {
		return cliIntentError(c, code)
	}
	body := map[string]any{"ok": true, "applied": apply && pl.Changed, "changed": pl.Changed, "inline": pl.Inline,
		"partial": pl.Partial, "low_memory": pl.Low, "drop_sets": pl.DropSets, "late": pl.Late, "drop_rules": pl.DropRules, "kept": pl.Kept, "delete_refs": len(pl.DeleteRefs)}
	if rev, ok := res["revision"]; ok {
		body["revision"] = rev
	}
	if !asJSON {
		if !pl.Changed {
			c.log("[tidy] 无需整理")
		} else if apply {
			c.log("[tidy] 已保存。用 homenet sync 输出的代际编号执行 homenet apply --generation <id>。确认维护窗口后才加 --window")
		} else {
			c.log("[tidy] 预览（未修改）。确认后运行 homenet tidy --apply")
		}
	}
	return cliIntentEmit(c, body)
}

func tidyPlan(tx *cfgTx, pl *compiler.TidyPlan, apply bool) map[string]any {
	cur, err := intent.Load(tx.dir, tx.st)
	switch {
	case err != nil || !cur.Valid:
		return cfgErr(codeInternal)
	case !cur.Present:
		return cfgErr("unmanaged")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	low, read, _ := inspectionReader(ctx)
	*pl = compiler.Tidy(ctx, cur, tx.st, low, read)
	if !apply || !pl.Changed {
		return map[string]any{}
	}
	// Revalidate against the final in-memory vault before writing either file.
	for _, r := range pl.DeleteRefs {
		if err := tx.st.Delete(r); err != nil {
			return cfgErr(codeInternal)
		}
	}
	res := intent.Validate(pl.Doc, tx.st)
	if len(res.Errors) > 0 {
		return cfgValidation(res.Errors)
	}
	rev := cur.Revision + 1
	if len(pl.DeleteRefs) > 0 {
		if out := tx.saveIntentPair(res.Doc, rev); out != nil {
			return out
		}
	} else if err := intent.Save(tx.dir, res.Doc, rev); err != nil {
		return cfgErr(codeInternal)
	}
	return map[string]any{"revision": rev}
}
