package surface

import (
	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// v4 read-only reports (read ACL group). Both run through callCfg (bounded
// stdin, session stripping, whitelist, redact identity guard on output),
// write nothing and spawn nothing. Findings carry {code, severity, path}.

// cfgReportMethods is the fixed table of the v4 report methods (read only).
var cfgReportMethods = map[string]cfgMethod{
	"audit_v4":      {params: map[string]paramSpec{}, run: runAuditV4},
	"render_report": {params: map[string]paramSpec{"task_id": {kindString, false}}, run: runRenderReport},
}

func runAuditV4(_ map[string]any) map[string]any {
	return compiler.Audit(compiler.DefaultPaths())
}

func runRenderReport(p map[string]any) map[string]any {
	id, _ := p["task_id"].(string)
	return compiler.Report(compiler.DefaultPaths(), id)
}
