package surface

import (
	"encoding/json"
	"strconv"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// nezha_status (read) and nezha_import (admin). This file must not import
// txn or task. nezha_status reads the intent, the vault metadata and the
// LKG cache only: zero writes, zero forks, no credential in the output.
// nezha_import holds .cfg.lock, writes secrets.yaml first and intent.json
// second, and restores the vault entries it wrote when the intent write
// fails; it never compiles or applies. task_start_nezha_pull is a task
// method (rpcd_task_methods.go) whose runner is taskrun_nezha_pull.go.

var cfgNezhaMethods = map[string]cfgMethod{
	"nezha_status": {params: map[string]paramSpec{}, run: runNezhaStatus},
	"nezha_import": {write: true, run: runNezhaImport, params: map[string]paramSpec{
		"vps_id": {kindInt, true}, "nodes": {kindArray, false}}},
}

func nezhaSignatures() map[string]any {
	return map[string]any{
		"nezha_status": map[string]any{},
		"nezha_import": map[string]any{"vps_id": 0, "nodes": []any{}},
	}
}

// nezhaSaveIntent is the intent write of nezha_import (a test seam for the
// rollback path; production never reassigns it).
var nezhaSaveIntent = intent.Save

func runNezhaStatus(_ map[string]any) map[string]any {
	v := readCfgView()
	if v.Code != "" {
		return cfgErr(v.Code)
	}
	sec := nezha.SectionOf(v.Loaded.Doc)
	st, err := nezha.LoadState(cfgDir())
	out := map[string]any{
		"enabled": sec.Enabled, "configured": v.Loaded.Valid && v.Loaded.Present && sec.Enabled && sec.PanelRef != "" && sec.PATRef != "",
		"export_path": nezha.ExportPath, "cache_readable": err == nil,
		"pulled_at": nullable(st.PulledAt), "result_code": nullable(st.ResultCode), "reason": nullable(st.Reason),
		"warnings": st.Warnings,
	}
	list := []any{}
	for _, id := range sec.Whitelist {
		list = append(list, vpsStatus(st, id))
	}
	out["vps"] = list
	return out
}

// vpsStatus is one whitelisted VPS: the cached state when present (never
// pulled: unknown), plus whether a cached export still validates.
func vpsStatus(st nezha.State, id int) map[string]any {
	e, ok := st.Find(id)
	if !ok {
		e = nezha.VPS{VPSID: id, Status: nezha.StatusUnknown, Reason: "never_pulled"}
	}
	_, reject, err := nezha.ReadExport(cfgDir(), id)
	return map[string]any{
		"vps_id": id, "status": e.Status, "reason": nullable(e.Reason),
		"last_pull_at": nullable(e.LastPullAt), "last_ok_at": nullable(e.LastOKAt),
		"export_available": err == nil && reject == "", "export_reject": nullable(e.Reject), "export": e.Export,
	}
}

// nezhaImportArgs validates {vps_id, nodes?}.
func nezhaImportArgs(p map[string]any) (int, []string, map[string]any) {
	id, err := strconv.Atoi(p["vps_id"].(json.Number).String())
	if err != nil || id < 1 {
		return 0, nil, cfgValidation(vault.ValidationErrors{{Path: "vps_id", Code: vault.CodeRange}})
	}
	var names []string
	raw, _ := p["nodes"].([]any)
	for _, x := range raw {
		s, ok := x.(string)
		if !ok || len(raw) > nezha.MaxExportNodes || has(names, s) {
			return 0, nil, cfgValidation(vault.ValidationErrors{{Path: "nodes", Code: vault.CodePattern}})
		}
		names = append(names, s)
	}
	return id, names, nil
}

func runNezhaImport(p map[string]any) map[string]any {
	id, names, e := nezhaImportArgs(p)
	if e != nil {
		return e
	}
	return withVault(func(tx *cfgTx) map[string]any { return importLocked(tx, id, names) })
}

// importLocked runs under .cfg.lock: plan, validate the merged intent,
// write secrets.yaml, then intent.json (rollback of the vault on failure).
func importLocked(tx *cfgTx, id int, names []string) map[string]any {
	cur, err := intent.Load(tx.dir, tx.st)
	switch {
	case err != nil || !cur.Present || !cur.Valid:
		return cfgValidation(vault.ValidationErrors{{Path: "intent", Code: vault.CodeRequired}})
	case !hasInt(nezha.SectionOf(cur.Doc).Whitelist, id):
		return cfgValidation(vault.ValidationErrors{{Path: "vps_id", Code: vault.CodeEnum}})
	}
	exp, reject, err := nezha.ReadExport(tx.dir, id)
	switch {
	case err != nil:
		return cfgErr(codeNotFound)
	case reject != "":
		return cfgValidation(vault.ValidationErrors{{Path: "export", Code: vault.CodePattern}})
	}
	plan, ok := nezha.Plan(exp, names)
	if !ok {
		return cfgValidation(vault.ValidationErrors{{Path: "nodes", Code: vault.CodeRefMissing}})
	}
	undo, e := putPlanned(tx, plan)
	if e != nil {
		return e
	}
	res := intent.Validate(nezha.MergeSelfNodes(cur.Doc, plan), tx.st)
	if len(res.Errors) > 0 {
		return cfgValidation(res.Errors)
	}
	if e := tx.save(); e != nil {
		return e
	}
	if err := nezhaSaveIntent(tx.dir, res.Doc, cur.Revision+1); err != nil {
		undo() // R5: same lock, restore the vault entries just written
		_ = tx.save()
		return cfgErr(codeInternal)
	}
	return map[string]any{"revision": cur.Revision + 1, "vps_id": id, "imported": plannedIDs(plan)}
}

// putPlanned stores the planned node credentials in memory and returns the
// undo that restores every entry it touched.
func putPlanned(tx *cfgTx, plan []nezha.Planned) (func(), map[string]any) {
	type prior struct {
		c  vault.Cred
		ok bool
	}
	old := map[string]prior{}
	for _, pl := range plan {
		if t, ok := tx.st.TypeOf(pl.ID); ok && t != vault.TypeNode {
			return nil, cfgValidation(vault.ValidationErrors{{Path: "nodes", Code: vault.CodeConflict}})
		}
		c, ok := tx.st.Cred(pl.ID)
		old[pl.ID] = prior{c, ok}
	}
	stamp := nowStamp()
	for _, pl := range plan {
		if tx.st.Put(pl.ID, pl.Cred(), stamp) != nil {
			return nil, cfgErr(codeInternal)
		}
	}
	return func() {
		for ref, o := range old {
			if o.ok {
				_ = tx.st.Put(ref, o.c, o.c.UpdatedAt)
			} else {
				_ = tx.st.Delete(ref)
			}
		}
	}, nil
}

func plannedIDs(plan []nezha.Planned) []string {
	out := []string{}
	for _, p := range plan {
		out = append(out, p.ID)
	}
	return out
}

func has(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func hasInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
