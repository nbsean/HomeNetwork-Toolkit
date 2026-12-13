package surface

import (
	"encoding/json"
	"slices"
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
		"vps_id": {kindInt, true}, "nodes": {kindArray, false}, "source": {kindString, false}}}, // v2.2.0: + source
}

func nezhaSignatures() map[string]any {
	return map[string]any{
		"nezha_status": map[string]any{},
		"nezha_import": map[string]any{"vps_id": 0, "nodes": []any{}, "source": "string"},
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
		list = append(list, vpsStatus(st, id, v.Loaded.Doc)) // v2.4.0: the config is read once per request
	}
	out["vps"] = list
	return out
}

// discoveredMeta (v2.2.0) is the non-secret summary of the cached discovery
// export of one VPS: names, regions, protocols, ports and whether each node
// is already imported. nil when there is none.
func discoveredMeta(id int, doc map[string]any, e *nezha.Export) map[string]any {
	if e == nil {
		return nil
	}
	have := map[string]bool{}
	nodes, _ := doc["self_nodes"].([]any)
	for _, x := range nodes {
		if m, ok := x.(map[string]any); ok {
			s, _ := m["id"].(string)
			have[s] = true
		}
	}
	list := []any{}
	for _, n := range e.Nodes {
		list = append(list, map[string]any{"name": n.Name, "region": n.Region, "protocol": n.Fields["protocol"],
			"port": n.Fields["port"], "imported": have[nezha.NodeID(id, n.Name)]})
	}
	return map[string]any{"generated_at": e.GeneratedAt, "nodes": list}
}

// vpsStatus is one whitelisted VPS: the cached state when present (never
// pulled: unknown), plus whether a cached export still validates.
func vpsStatus(st nezha.State, id int, doc map[string]any) map[string]any {
	e, ok := st.Find(id)
	if !ok {
		e = nezha.VPS{VPSID: id, Status: nezha.StatusUnknown, Reason: "never_pulled"}
	}
	full, reject, err := nezha.ReadExport(cfgDir(), id)
	var export, disc *nezha.Export
	if err == nil && reject == "" {
		export = &full
	}
	if d, reject, e := nezha.ReadDiscovered(cfgDir(), id); e == nil && reject == "" {
		disc = &d
	}
	return map[string]any{
		"vps_id": id, "status": e.Status, "reason": nullable(e.Reason),
		"last_pull_at": nullable(e.LastPullAt), "last_ok_at": nullable(e.LastOKAt),
		"export_available": err == nil && reject == "", "export_reject": nullable(e.Reject), "export": exportView(id, e.Export, doc, export),
		"discovered": discoveredMeta(id, doc, disc),             // v2.2.0
		"nodes":      nodesView(id, e.Nodes, doc, export, disc), // v2.3.0: every node of the VPS (no credential)
	}
}

// nezhaImportArgs validates {vps_id, nodes?, source?}.
func nezhaImportArgs(p map[string]any) (int, []string, map[string]any) {
	if s, has := p["source"]; has && s != "export" && s != "discovered" { // v2.2.0
		return 0, nil, cfgValidation(vault.ValidationErrors{{Path: "source", Code: vault.CodeEnum}})
	}
	id, err := strconv.Atoi(p["vps_id"].(json.Number).String())
	if err != nil || id < 1 {
		return 0, nil, cfgValidation(vault.ValidationErrors{{Path: "vps_id", Code: vault.CodeRange}})
	}
	var names []string
	raw, _ := p["nodes"].([]any)
	for _, x := range raw {
		s, ok := x.(string)
		if !ok || len(raw) > nezha.MaxExportNodes || slices.Contains(names, s) {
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
	discovered := p["source"] == "discovered" // v2.2.0
	return withVault(func(tx *cfgTx) map[string]any { return importLocked(tx, id, names, discovered) })
}

// importLocked runs under .cfg.lock: plan, validate the merged intent,
// write secrets.yaml, then intent.json (rollback of the vault on failure).
func importLocked(tx *cfgTx, id int, names []string, discovered bool) map[string]any {
	cur, err := intent.Load(tx.dir, tx.st)
	switch {
	case err != nil || !cur.Present || !cur.Valid:
		return cfgValidation(vault.ValidationErrors{{Path: "intent", Code: vault.CodeRequired}})
	case !slices.Contains(nezha.SectionOf(cur.Doc).Whitelist, id):
		return cfgValidation(vault.ValidationErrors{{Path: "vps_id", Code: vault.CodeEnum}})
	}
	read := nezha.ReadExport
	if discovered { // v2.2.0: the cached discovery export (same validation)
		read = nezha.ReadDiscovered
	}
	exp, reject, err := read(tx.dir, id)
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
	out := map[string]any{"revision": cur.Revision + 1, "vps_id": id, "imported": plannedIDs(plan)}
	if discovered {
		out["source"] = "discovered"
	}
	return out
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

// nodesView (v2.3.0) is the VPS node status plus, per node, whether the
// router has imported it and from where it can be imported ("export" for
// HomeNet nodes, "discovered" for third-party ones, "" when neither cache
// carries it).
func nodesView(id int, s *nezha.NodesStatus, doc map[string]any, export, disc *nezha.Export) map[string]any {
	if s == nil {
		return nil
	}
	have := map[string]bool{}
	nodes, _ := doc["self_nodes"].([]any)
	for _, x := range nodes {
		if m, ok := x.(map[string]any); ok {
			v, _ := m["id"].(string)
			have[v] = true
		}
	}
	inExport, inDisc := map[string]bool{}, map[string]bool{}
	if export != nil {
		for _, n := range export.Nodes {
			inExport[n.Name] = true
		}
	}
	if disc != nil {
		for _, n := range disc.Nodes {
			inDisc[n.Name] = true
		}
	}
	list := make([]any, 0, len(s.Nodes))
	for _, n := range s.Nodes {
		from := ""
		switch {
		case n.Source != "third" && inExport[n.Name]:
			from = "export"
		case n.Source == "third" && inDisc[n.Name]:
			from = "discovered"
		}
		nodeID := nezha.NodeID(id, n.Name)
		list = append(list, map[string]any{"name": n.Name, "protocol": n.Protocol, "port": n.Port, "transport": n.Transport,
			"shared": n.Shared, "source": n.Source, "engine": n.Engine, "version": n.Version, "state": n.State, "group": n.Group,
			"actions": n.Actions, "blocked": n.Blocked, "cert_expires": n.CertExpires, "renew_result": n.RenewResult, "node_id": nodeID, "imported": have[nodeID], "import_from": from})
	}
	return map[string]any{"version": s.Version, "generated_at": s.GeneratedAt, "front_port": s.FrontPort, "firewall": s.Firewall,
		"nodes": list, "groups": s.Groups, "forms": s.Forms}
}

// exportView (v2.3.2) is the cached export metadata with, per node, whether
// the router has imported it (the console lists these before the VPS has
// reported its node list).
func exportView(id int, e *nezha.ExportMeta, doc map[string]any, full *nezha.Export) any {
	if e == nil {
		return nil
	}
	have := map[string]bool{}
	nodes, _ := doc["self_nodes"].([]any)
	for _, x := range nodes {
		if m, ok := x.(map[string]any); ok {
			v, _ := m["id"].(string)
			have[v] = true
		}
	}
	ports := map[string]string{}
	if full != nil {
		for _, n := range full.Nodes {
			ports[n.Name] = n.Fields["port"]
		}
	}
	list := make([]any, 0, len(e.Nodes))
	for _, n := range e.Nodes {
		list = append(list, map[string]any{"name": n.Name, "region": n.Region, "protocol": n.Protocol, "port": ports[n.Name],
			"imported": have[nezha.NodeID(id, n.Name)]})
	}
	return map[string]any{"nodes_sha256_prefix": e.NodesSHA256Prefix, "generated_at": e.GeneratedAt, "fetched_at": e.FetchedAt, "nodes": list}
}
