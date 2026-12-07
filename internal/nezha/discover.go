// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Existing-node discovery (v2.2.0, task_start_vps_discover): a
// DeployRequest with Mode DiscoverMode runs the deploy's stages 1-3
// unchanged (scope preflight with the one-time deploy PAT, sha256-verified
// upload of the packaged discover-nodes.sh to RemoteDiscover + StageSuffix,
// one server.exec of a fixed template that renames it onto RemoteDiscover
// first):
//
//	mv -f '<RemoteDiscover>.new' '<RemoteDiscover>' && exec '<RemoteDiscover>' --vps-id '<id>' --region '<region>'
//
// The script only reads the VPS's existing proxy configurations (host
// processes, systemd services and Docker containers alike) and writes the
// client side of the usable inbounds to DiscoveredPath in the
// homenet.node-export v1 format. Stage 4 reads that file once with the
// one-time deploy PAT (fs.read, the pull's transport and integrity checks)
// and validates it with ParseExport (closed schema, sha256, private-material
// scan, vault node rules) before it is cached as discovered-<id>.json.
// Nothing is imported, synced or applied: nezha_import with source
// "discovered" imports the nodes the operator picks.

// Discover constants.
const (
	DiscoverMode = "discover"
	DiscoverOK   = "VPS_DISCOVER_OK"
	// RemoteDiscover is the VPS-side path of discover-nodes.sh.
	RemoteDiscover = "/var/lib/homenet-deploy/discover-nodes.sh"
	// DiscoverScriptRel is the packaged script below the share directory.
	DiscoverScriptRel = "vps/discover-nodes.sh"
	// DiscoveredPath is the VPS-side discovery export.
	DiscoveredPath = "/etc/homenet-export/discovered.v1.json"
	discoverDone   = "homenet-discover: done"
	discoverLine   = "homenet-discover: "
)

// validateDiscover: region is required (every discovered node gets it);
// every deploy, cleanup and renew field must be empty.
func (r DeployRequest) validateDiscover() string {
	switch {
	case !slices.Contains(intent.Regions, r.Region):
		return "region"
	case r.Protocol != "" || r.Port != 0 || r.SNI+r.Dest+r.NodeName+r.Host+r.Path+r.Transport != "" || r.AutoImport || r.Force:
		return "mode"
	}
	return ""
}

func discoverCommand(r DeployRequest) string {
	return "exec '" + RemoteDiscover + "' --vps-id " + shellQuote(strconv.Itoa(r.VPSID)) + " --region " + shellQuote(r.Region)
}

// DiscoverResult is the closed task result of a discovery: the exported
// node count, the skipped inbound count and the skip reasons (closed tokens).
type DiscoverResult struct {
	Exported int
	Skipped  int
	Reasons  []string
}

// Data is the structured task result.
func (r DiscoverResult) Data() map[string]any {
	rs := r.Reasons
	if rs == nil {
		rs = []string{}
	}
	return map[string]any{"exported": r.Exported, "skipped": r.Skipped, "skip_reasons": rs}
}

var discoverReasons = map[string]bool{
	"port_not_fixed": true, "no_client": true, "no_aead_client": true, "public_key_not_derivable": true,
	"unsupported_flow": true, "no_host_name": true, "unsupported_path": true, "unsupported_network": true,
	"unsupported_security": true, "certificate_unreadable": true, "tls_disabled": true, "obfs_not_supported": true,
	"no_host_name_or_path": true, "unsupported_transport": true, "no_public_ipv4": true, "too_many_nodes": true,
}

// parseDiscoverOut reads the script's "homenet-discover:" lines: counts and
// closed reason tokens only (an unknown reason becomes "unsupported").
func parseDiscoverOut(out string) DiscoverResult {
	res := DiscoverResult{}
	seen := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(l), discoverLine)
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		switch {
		case len(f) >= 4 && f[0] == "skip":
			res.Skipped++
			reason := f[3]
			if !discoverReasons[reason] {
				reason = "unsupported"
			}
			if !seen[reason] {
				seen[reason] = true
				res.Reasons = append(res.Reasons, reason)
			}
		case len(f) == 2 && f[0] == "exported":
			if n, err := strconv.Atoi(f[1]); err == nil && n >= 0 && n <= MaxExportNodes {
				res.Exported = n
			}
		}
	}
	return res
}

// discoverRead is stage 4: one fs.read of DiscoveredPath with the deploy
// PAT (same transport and integrity checks as the pull's readExport),
// ParseExport, then the private cache file discovered-<id>.json.
func (d *deployer) discoverRead(ctx context.Context, id int, etc string) (Export, string) {
	var r fsReadResult
	args := map[string]any{"server_id": id, "path": DiscoveredPath, "length": MaxExportBytes + 1, "encoding": "utf8"}
	if err := d.tool(ctx, "fs.read", args, &r, false); err != nil {
		return Export{}, "fs_read_" + FailClass(err)
	}
	raw, reason := checkRead(r)
	if reason != "" {
		return Export{}, reason
	}
	e, rej := ParseExport(raw, id)
	if rej != "" {
		return Export{}, "export_" + rej
	}
	if err := writeDiscovered(etc, id, raw); err != nil {
		return Export{}, "cache_write"
	}
	return e, ""
}

// DiscoveredFile is the cached discovery export of one VPS.
func DiscoveredFile(etc string, id int) string {
	return filepath.Join(CacheDir(etc), "discovered-"+strconv.Itoa(id)+".json")
}

func writeDiscovered(etc string, id int, raw []byte) error {
	if err := ensureCache(etc); err != nil {
		return err
	}
	return platform.WritePrivateFile(DiscoveredFile(etc, id), raw)
}

// clearDiscovered removes a stale discovery cache (a run that found nothing).
func clearDiscovered(etc string, id int) {
	_ = os.Remove(DiscoveredFile(etc, id))
}

// ReadDiscovered returns the cached, re-validated discovery export.
func ReadDiscovered(etc string, id int) (Export, string, error) {
	b, err := platform.ReadRegularFile(DiscoveredFile(etc, id), MaxExportBytes)
	if err != nil {
		return Export{}, "", err
	}
	e, reason := ParseExport(b, id)
	return e, reason, nil
}

// discoverFinish turns a finished stage 3 into the outcome (stage 4 read).
func (s DeploySpec) discoverFinish(ctx context.Context, d *deployer) DeployOutcome {
	res := parseDiscoverOut(d.out)
	if res.Exported == 0 {
		clearDiscovered(s.Pull.Etc, s.Req.VPSID)
		return DeployOutcome{ResultCode: DiscoverOK, Stage: 3, Data: res.Data()}
	}
	e, reason := d.discoverRead(ctx, s.Req.VPSID, s.Pull.Etc)
	if reason != "" {
		return deployFail(4, reason)
	}
	res.Exported = len(e.Nodes)
	s.logf("stage 4: discovered nodes read and validated (" + strconv.Itoa(res.Exported) + ")")
	return DeployOutcome{ResultCode: DiscoverOK, Stage: 4, Data: res.Data()}
}
