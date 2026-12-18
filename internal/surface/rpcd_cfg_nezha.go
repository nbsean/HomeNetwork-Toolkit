package surface

import (
	"encoding/json"
	"slices"
	"strconv"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// nezha_status (read) and nezha_import (admin). This file must not import
// txn or task. nezha_status reads the intent, the vault metadata and the
// LKG cache only: zero writes, zero forks, no credential in the output.
// nezha_import holds .cfg.lock, writes secrets.yaml first and intent.json
// second, and restores the vault entries it wrote when the intent write
// fails; it never compiles or applies. task_start_nezha_pull is a task
// method (rpcd_task_methods.go) whose runner is taskrun_nezha_pull.go.

var cfgNezhaMethods = []cfgMethod{
	{name: "nezha_status", run: runNezhaStatus},
	{name: "nezha_import", write: true, run: runNezhaImport, params: []paramSpec{
		{"vps_id", kindInt, true}, {"nodes", kindArray, false}, {"source", kindString, false}}}, // v2.2.0: + source
}

// All imports (including automated imports) use the same durable pair.
var saveNodePair = (*cfgTx).saveIntentPair

func (tx *cfgTx) saveIntentPair(doc map[string]any, rev int) map[string]any {
	data, err := intent.Encode(doc, rev)
	if err != nil {
		return cfgErr(codeInternal)
	}
	return tx.savePair(intent.Path(tx.dir), data)
}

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
	// All three views of each VPS use the same request-local node index.
	have := map[string]bool{}
	nodes, _ := v.Loaded.Doc["self_nodes"].([]any)
	for _, x := range nodes {
		if m, ok := x.(map[string]any); ok {
			id, _ := m["id"].(string)
			have[id] = true
		}
	}
	list := make([]any, 0, len(sec.Whitelist))
	for _, id := range sec.Whitelist {
		list = append(list, vpsStatus(st, id, have))
	}
	out["vps"] = list
	return out
}

// discoveredMeta (v2.2.0) is the non-secret summary of the cached discovery
// export of one VPS: names, regions, protocols, ports and whether each node
// is already imported. nil when there is none.
func discoveredMeta(id int, have map[string]bool, e *nezha.Export) map[string]any {
	if e == nil {
		return nil
	}
	list := make([]any, 0, len(e.Nodes))
	for _, n := range e.Nodes {
		list = append(list, map[string]any{"name": n.Name, "region": n.Region, "protocol": n.Fields["protocol"],
			"port": n.Fields["port"], "imported": have[nezha.NodeID(id, n.Name)]})
	}
	return map[string]any{"generated_at": e.GeneratedAt, "nodes": list}
}

// vpsStatus is one whitelisted VPS: the cached state when present (never
// pulled: unknown), plus whether a cached export still validates.
func vpsStatus(st nezha.State, id int, have map[string]bool) map[string]any {
	e, ok := st.Find(id)
	if !ok {
		e = nezha.VPS{VPSID: id, Status: nezha.StatusUnknown, Reason: "never_pulled"}
	}
	// A cached export can still be verified and imported offline, but an
	// unconfirmed VPS must not expose cached management actions as current.
	if e.Status != nezha.StatusOnline && !e.ExportFresh {
		e.Nodes = nil
	}
	full, reject, err := st.ReadExport(cfgDir(), id)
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
		"export_fresh": e.ExportFresh, "export_available": err == nil && reject == "", "export_reject": nullable(e.Reject), "export": exportView(id, e.Export, have, export),
		"discovered": discoveredMeta(id, have, disc),             // v2.2.0
		"nodes":      nodesView(id, e.Nodes, have, export, disc), // v2.3.0: every node of the VPS (no credential)
	}
}

// nezhaImportArgs validates {vps_id, nodes?, source?}.
func nezhaImportArgs(p map[string]any) (int, []string, map[string]any) {
	if s, has := p["source"]; has && s != "export" && s != "discovered" { // v2.2.0
		return 0, nil, cfgFieldError("source", vault.CodeEnum)
	}
	id, err := strconv.Atoi(p["vps_id"].(json.Number).String())
	if err != nil || id < 1 {
		return 0, nil, cfgFieldError("vps_id", vault.CodeRange)
	}
	var names []string
	raw, _ := p["nodes"].([]any)
	for _, x := range raw {
		s, ok := x.(string)
		if !ok || len(raw) > nezha.MaxExportNodes || slices.Contains(names, s) {
			return 0, nil, cfgFieldError("nodes", vault.CodePattern)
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
		return cfgFieldError("intent", vault.CodeRequired)
	case !slices.Contains(nezha.SectionOf(cur.Doc).Whitelist, id):
		return cfgFieldError("vps_id", vault.CodeEnum)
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
		return cfgFieldError("export", vault.CodePattern)
	}
	plan, ok := nezha.Plan(exp, names)
	if !ok {
		return cfgFieldError("nodes", vault.CodeRefMissing)
	}
	stamp := nowUTC()
	for _, pl := range plan {
		if typ, ok := tx.st.TypeOf(pl.ID); ok && typ != vault.TypeNode {
			return cfgFieldError("nodes", vault.CodeConflict)
		}
		if tx.st.PutIfChanged(pl.ID, pl.Cred(), stamp) != nil {
			return cfgErr(codeInternal)
		}
	}
	res := intent.Validate(nezha.MergeSelfNodes(cur.Doc, plan), tx.st)
	if len(res.Errors) > 0 {
		return cfgValidation(res.Errors)
	}
	rev := cur.Revision
	unchanged := false
	if intent.Unchanged(tx.dir, res.Doc, rev) {
		raw, err := tx.st.Encode()
		unchanged = err == nil && platform.MatchesPrivateFile(vault.Path(tx.dir), raw)
	}
	if !unchanged {
		rev++
		if e := saveNodePair(tx, res.Doc, rev); e != nil {
			return e
		}
	}
	out := map[string]any{"revision": rev, "vps_id": id, "imported": plannedIDs(plan)}
	if discovered {
		out["source"] = "discovered"
	}
	return out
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
func nodesView(id int, s *nezha.NodesStatus, have map[string]bool, export, disc *nezha.Export) map[string]any {
	if s == nil {
		return nil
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
			"verify_pending": n.VerifyPending, "export_limited": n.ExportLimited,
			"actions": n.Actions, "blocked": n.Blocked, "cert_expires": n.CertExpires, "renew_result": n.RenewResult, "node_id": nodeID, "imported": have[nodeID], "import_from": from})
	}
	return map[string]any{"version": s.Version, "generated_at": s.GeneratedAt, "front_port": s.FrontPort, "firewall": s.Firewall,
		"nodes": list, "groups": s.Groups, "forms": s.Forms, "export_limit": nezha.MaxExportNodes}
}

// exportView (v2.3.2) is the cached export metadata with, per node, whether
// the router has imported it (the console lists these before the VPS has
// reported its node list).
func exportView(id int, e *nezha.ExportMeta, have map[string]bool, full *nezha.Export) any {
	if e == nil {
		return nil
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
