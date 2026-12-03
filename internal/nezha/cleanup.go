package nezha

import "strings"

// VPS cleanup (B4, Contract v2 task_start_vps_cleanup): a DeployRequest
// with Mode set runs the deploy's stages 1-3 unchanged (scope preflight
// with the one-time deploy PAT, sha256-verified upload of the packaged
// script, one server.exec of a fixed template, see renderCommand):
//
//	exec <RemoteScript> --remove '<protocol>' --vps-id '<id>'
//	exec <RemoteScript> --uninstall
//
// The script's cleanup mode never touches the firewall. Nothing is pulled,
// imported, synced or applied, and router-side imported nodes are kept.

// Cleanup result codes and modes.
const (
	CleanupOK        = "VPS_CLEANUP_OK"
	CleanupRemove    = "remove"
	CleanupUninstall = "uninstall"
)

// validateCleanup: protocol is required for remove and rejected for
// uninstall; every deploy-only field must be empty.
func (r DeployRequest) validateCleanup() string {
	switch {
	case r.Mode == CleanupUninstall:
		if r.Protocol != "" {
			return "protocol"
		}
	case r.Mode != CleanupRemove:
		return "mode"
	default:
		if _, ok := lookupProto(r.Protocol); !ok {
			return "protocol"
		}
	}
	if r.Port != 0 || r.SNI != "" || r.Dest != "" || r.NodeName != "" || r.Region != "" || r.AutoImport {
		return "mode"
	}
	return ""
}

func (r DeployRequest) stage3() string {
	if r.Mode != "" {
		return "stage 3: remote cleanup finished"
	}
	return "stage 3/4: remote deploy finished, export written"
}

// cleanupDone parses the script's "homenet-deploy:" lines into the closed
// result: removed protocols (+ "shared" for uninstall: xray, script and
// state), whether the export is gone and the export nodes left (null when
// the output does not tell; two protocols at most, so 1 when rewritten).
func (s DeploySpec) cleanupDone(out string) DeployOutcome {
	r := s.Req
	res := CleanupResult{Mode: r.Mode, Removed: []string{}, ExportNodesLeft: -1}
	for _, p := range []string{DeployProtocol, DeployHy2} {
		if (r.Mode == CleanupUninstall || p == r.Protocol) && !strings.Contains(out, "nothing to remove for "+p+"\n") {
			res.Removed = append(res.Removed, p)
		}
	}
	res.ExportDeleted = r.Mode == CleanupUninstall || strings.Contains(out, "export deleted")
	switch {
	case res.ExportDeleted:
		res.ExportNodesLeft = 0
	case strings.Contains(out, "homenet-deploy: export "):
		res.ExportNodesLeft = 1
	}
	if r.Mode == CleanupUninstall {
		res.Removed = append(res.Removed, "shared")
	} else {
		res.Protocol = r.Protocol
	}
	return DeployOutcome{ResultCode: CleanupOK, Stage: 3, Data: res.Data(), Cleanup: &res}
}
