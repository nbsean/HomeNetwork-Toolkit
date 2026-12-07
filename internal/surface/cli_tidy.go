// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"path/filepath"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v2.1.0: `homenet tidy [--json] [--apply]` (CLI only, no ubus method).
// Preview by default: public rule set URLs move from the vault into the
// intent, redundant community rule sets and single-line rules are removed,
// reject rule sets move behind the domestic tiers. --apply writes the intent
// (revision + 1) and drops the vault entries it no longer needs, under the
// configuration lock; `homenet sync` + `homenet apply` then publish it (the
// changes are all inside the owned rule sections: a hot reload).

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
	var pl compiler.TidyPlan
	var res map[string]any
	if apply {
		res = withVault(func(tx *cfgTx) map[string]any { return tidyWrite(tx, &pl) })
	} else {
		v := readCfgView()
		if v.Code != "" {
			return cliIntentEmit(c, map[string]any{"ok": false, "code": v.Code}, 1)
		}
		st, code := loadVault(cfgDir())
		if code != "" {
			return cliIntentEmit(c, map[string]any{"ok": false, "code": code}, 1)
		}
		pl = compiler.Tidy(tidyInput(v.Loaded.Doc, st))
		res = map[string]any{}
	}
	if code, _ := res["code"].(string); code != "" {
		return cliIntentEmit(c, map[string]any{"ok": false, "code": code}, 1)
	}
	body := map[string]any{"ok": true, "applied": apply && pl.Changed, "changed": pl.Changed, "inline": pl.Inline,
		"drop_sets": pl.DropSets, "late": pl.Late, "drop_rules": pl.DropRules, "kept": pl.Kept, "delete_refs": len(pl.DeleteRefs)}
	if rev, ok := res["revision"]; ok {
		body["revision"] = rev
	}
	if !asJSON {
		c.log("[tidy] " + map[bool]string{true: "已写入意图；运行 homenet sync 与 homenet apply 生效（热重载）", false: "预览（未修改）；确认后运行 homenet tidy --apply"}[apply && pl.Changed])
	}
	return cliIntentEmit(c, body, 0)
}

// tidyInput reads the core's GeoSite.dat and the cached custom rule set
// files (read-only; a missing file only makes the proof keep more rules).
func tidyInput(doc map[string]any, st *vault.Store) compiler.TidyInput {
	oc := platform.LoadCLIEnv().OpenClashDir
	in := compiler.TidyInput{Doc: doc, Vault: st, Sets: map[string][]byte{}}
	if b, err := platform.ReadRegularFile(filepath.Join(oc, "GeoSite.dat"), 64<<20); err == nil {
		in.GeoSite = b
	}
	for _, s := range asAnyList(doc["rule_sets"]) {
		m, _ := s.(map[string]any)
		id, _ := m["id"].(string)
		for _, ext := range []string{"txt", "yaml"} {
			if b, err := platform.ReadRegularFile(filepath.Join(oc, "rule_provider", "u-"+id+"."+ext), 8<<20); err == nil {
				in.Sets["u-"+id] = b
			}
		}
	}
	return in
}

func asAnyList(x any) []any { l, _ := x.([]any); return l }

// tidyWrite applies the plan under the configuration lock.
func tidyWrite(tx *cfgTx, pl *compiler.TidyPlan) map[string]any {
	cur, err := intent.Load(tx.dir, tx.st)
	switch {
	case err != nil || !cur.Valid:
		return cfgErr(codeInternal)
	case !cur.Present:
		return cfgErr("unmanaged")
	}
	*pl = compiler.Tidy(tidyInput(cur.Doc, tx.st))
	if !pl.Changed {
		return map[string]any{}
	}
	res := intent.Validate(pl.Doc, tx.st)
	if len(res.Errors) > 0 {
		return cfgValidation(res.Errors)
	}
	rev := cur.Revision + 1
	if err := intent.Save(tx.dir, res.Doc, rev); err != nil {
		return cfgErr(codeInternal)
	}
	for _, r := range pl.DeleteRefs {
		_ = tx.st.Delete(r)
	}
	if out := tx.save(); out != nil {
		return out
	}
	return map[string]any{"revision": rev}
}
