// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"regexp"
	"slices"
	"strings"
)

// Router-triggered certificate renewal (v1.3 B3b, task_start_acme_renew):
// a DeployRequest with Mode RenewMode runs the deploy's stages 1-3
// unchanged (scope preflight with the one-time deploy PAT, sha256-verified
// upload of the packaged acme-renew.sh to RemoteAcme + StageSuffix, one
// server.exec of a fixed template that renames it onto RemoteAcme first):
//
//	mv -f '<RemoteAcme>.new' '<RemoteAcme>' && exec '<RemoteAcme>' renew [--host '<host>'] [--force]
//
// The script decides whether renewal is due (it never calls the ACME
// client for a pair valid for more than 30 days unless --force, which is
// operator-only because of the CA rate limit) and prints one
// "renew_result:" line, parsed into RenewResult. Nothing is pulled,
// imported, synced or applied.

// Renew constants.
const (
	RenewMode = "renew"
	RenewOK   = "VPS_RENEW_OK"
	// RemoteAcme is the VPS-side path of acme-renew.sh (the path its
	// renewal timer runs and deploy-node.sh's cleanup removes).
	RemoteAcme = "/var/lib/homenet-deploy/acme-renew.sh"
	// AcmeScriptRel is the packaged script below the share directory.
	AcmeScriptRel = "vps/acme-renew.sh"
	acmeDone      = "homenet-acme: done"
	renewLine     = "homenet-acme: renew_result: "
)

var (
	reStamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
	reSHA   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// validateRenew: host is optional (the issued host by default) and follows
// the hy2_name mirror; every deploy and cleanup field must be empty.
func (r DeployRequest) validateRenew() string {
	switch {
	case r.Protocol != "":
		return "protocol"
	case r.Host != "" && !hy2Name(r.Host):
		return "host"
	case r.Port != 0 || r.SNI+r.Dest+r.NodeName+r.Region+r.Path+r.Transport != "" || r.AutoImport:
		return "mode"
	}
	return ""
}

func renewCommand(r DeployRequest) string {
	c := "exec '" + RemoteAcme + "' renew"
	if r.Host != "" {
		c += " --host " + shellQuote(r.Host)
	}
	if r.Force {
		c += " --force"
	}
	return c
}

// remote / scriptRel / done select the script of the request's mode.
func (r DeployRequest) remote() string {
	switch r.Mode {
	case RenewMode:
		return RemoteAcme
	case DiscoverMode: // v2.2.0
		return RemoteDiscover
	case NodesMode: // v2.3.0
		return RemoteNodes
	}
	return RemoteScript
}

// ScriptPath is the packaged script (below the share directory) of the
// request's mode.
func (r DeployRequest) ScriptPath() string {
	switch r.Mode {
	case RenewMode:
		return AcmeScriptRel
	case DiscoverMode: // v2.2.0
		return DiscoverScriptRel
	case NodesMode: // v2.3.0
		return NodesScriptRel
	}
	return ScriptRel
}

func (r DeployRequest) done() string {
	switch r.Mode {
	case RenewMode:
		return acmeDone
	case DiscoverMode: // v2.2.0
		return discoverDone
	case NodesMode: // v2.3.0
		return nodesDone
	}
	return doneMarker
}

// renewDone parses the script's single result line; only closed tokens,
// a UTC stamp, a validated host and 64-hex certificate hashes survive.
func renewDone(out string) DeployOutcome {
	_, line, ok := strings.Cut(out, renewLine)
	line, _, _ = strings.Cut(line, "\n")
	f := strings.Fields(line)
	if !ok || len(f) == 0 {
		return deployFail(3, "remote_incomplete")
	}
	res := RenewResult{LastResult: "unknown"}
	if slices.Contains([]string{"renewed", "unchanged", "not_due"}, f[0]) {
		res.LastResult = f[0]
	}
	res.Renewed = res.LastResult == "renewed"
	for _, kv := range f[1:] {
		k, v, _ := strings.Cut(kv, "=")
		switch {
		case k == "host" && hy2Name(v):
			res.Host = v
		case k == "not_after" && reStamp.MatchString(v):
			res.NotAfter = v
		case k == "chain_sha256":
			for _, h := range strings.Split(v, ",") {
				if reSHA.MatchString(h) {
					res.Chain = append(res.Chain, h)
				}
			}
		}
	}
	return DeployOutcome{ResultCode: RenewOK, Stage: 3, Renew: &res}
}

// MatchPins sets FingerprintMatch from the ca_sha256 pins of the router's
// nodes served by this certificate: nil when none is pinned, true when
// every pin is the hash of a certificate in the installed chain, false
// when any pin is not (that node fails its handshake until re-pinned).
func (r *RenewResult) MatchPins(pins []string) {
	if len(pins) == 0 {
		r.FingerprintMatch = nil
		return
	}
	m := true
	for _, p := range pins {
		m = m && slices.Contains(r.Chain, p)
	}
	r.FingerprintMatch = &m
}
