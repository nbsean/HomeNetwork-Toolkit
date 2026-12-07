// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"slices"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Per-protocol closed validator dispatch table of task_start_vps_deploy
// (v1.3 B1, Contract v3 foundation). Each registered protocol owns:
//
//   - params: its closed set of protocol-specific request keys (all JSON
//     strings, all required; the rpcd parse adds them to the common keys
//     vps_id, protocol, port, node_name, region, auto_import, deploy_pat);
//   - validate: the field checks in the order of the original flat switch
//     (port, then the protocol fields); the first offending field name is
//     returned and its value is never echoed.
//
// node_name and region are common and checked after the protocol entry.
// Only registered protocols are deployable or removable (cleanup); the
// table is closed: nothing outside it is ever rendered into a command.
//
// v1.3 B2 fills the reserved slot: "vless-ws-tls" (VLESS + WS/XHTTP + TLS
// behind a CDN) takes the operator-supplied host, path and transport
// instead of sni / dest, and has its own command template (deploy.go).
const DeployWSTLS = "vless-ws-tls"

type deployProto struct {
	name     string
	params   []string
	validate func(r DeployRequest) string
}

var deployProtos = []deployProto{
	{name: DeployHy2, params: []string{"sni", "dest"}, validate: validateHy2},
	{name: DeployProtocol, params: []string{"sni", "dest"}, validate: validateReality},
	{name: DeployWSTLS, params: []string{"host", "path", "transport"}, validate: validateWSTLS},
}

func lookupProto(name string) (*deployProto, bool) {
	for i := range deployProtos {
		if deployProtos[i].name == name {
			return &deployProtos[i], true
		}
	}
	return nil, false
}

// DeployProtocols is the closed deploy protocol set, sorted (Contract v3
// capabilities.vps_protocols).
func DeployProtocols() []string {
	out := make([]string, len(deployProtos))
	for i, p := range deployProtos {
		out[i] = p.name
	}
	return out
}

// DeployProtoParams is the closed protocol-specific key set of protocol
// (known=true: all required). For an unregistered protocol it is the union
// over the table (known=false: all optional), so an unknown protocol is
// still reported as E_VALIDATION path "protocol".
func DeployProtoParams(protocol string) (keys []string, known bool) {
	if p, ok := lookupProto(protocol); ok {
		return p.params, true
	}
	var out []string
	for _, p := range deployProtos {
		for _, k := range p.params {
			if !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	return out, false
}

// deployPortOK: 443, or an unprivileged port.
func deployPortOK(p int) bool { return p == 443 || (p >= 1024 && p <= 65535) }

// validateReality: sni is a host name, dest is host:port.
func validateReality(r DeployRequest) string {
	host, port, cut := strings.Cut(r.Dest, ":")
	dp, err := strconv.Atoi(port)
	switch {
	case !deployPortOK(r.Port):
		return "port"
	case r.Host != "" || r.Path != "" || r.Transport != "":
		return wsOnly(r)
	case !validHost(r.SNI):
		return "sni"
	case !cut || !validHost(host) || err != nil || dp < 1 || dp > 65535 || strconv.Itoa(dp) != port:
		return "dest"
	}
	return ""
}

// validateHy2: sni is empty (the script picks one) or a neutral hy2Name;
// dest is always empty.
func validateHy2(r DeployRequest) string {
	switch {
	case !deployPortOK(r.Port):
		return "port"
	case r.SNI != "" && !hy2Name(r.SNI):
		return "sni"
	case r.Dest != "":
		return "dest"
	case r.Host != "" || r.Path != "" || r.Transport != "":
		return wsOnly(r)
	}
	return ""
}

// wsOnly names the first vless-ws-tls-only field set on another protocol.
func wsOnly(r DeployRequest) string {
	switch {
	case r.Host != "":
		return "host"
	case r.Path != "":
		return "path"
	}
	return "transport"
}

// validateWSTLS (v1.3 B2): host is the CDN / own domain, with the hy2Name
// rule (lowercase DNS name of 2+ labels, no IP literal, neutral); path is
// vault.ValidWSPath and neutral (deploy-node.sh ws_path); transport is ws
// or xhttp; sni and dest are never sent.
func validateWSTLS(r DeployRequest) string {
	switch {
	case !deployPortOK(r.Port):
		return "port"
	case r.SNI != "":
		return "sni"
	case r.Dest != "":
		return "dest"
	case !hy2Name(r.Host):
		return "host"
	case !vault.ValidWSPath(r.Path) || !neutralName(r.Path):
		return "path"
	case r.Transport != "ws" && r.Transport != "xhttp":
		return "transport"
	}
	return ""
}
