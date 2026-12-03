// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"strconv"
	"strings"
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
// B2 slot (reserved, NOT registered): "vless-ws-tls" (VLESS + WS/XHTTP +
// TLS via a CDN) will add one row here with its own params (e.g. the
// operator-supplied CDN host and path) and validator, plus its
// renderCommand flags. Until then it is refused as an unknown protocol.
const ReservedWSTLS = "vless-ws-tls"

type deployProto struct {
	name     string
	params   []string
	validate func(r DeployRequest) string
}

var deployProtos = []deployProto{
	{name: DeployHy2, params: []string{"sni", "dest"}, validate: validateHy2},
	{name: DeployProtocol, params: []string{"sni", "dest"}, validate: validateReality},
	// {name: ReservedWSTLS, ...} — B2, see above.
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

// DeployProtoParams is the closed protocol-specific key set of protocol;
// for an unregistered protocol it is the union over the table, so an
// unknown protocol is still reported as E_VALIDATION path "protocol".
func DeployProtoParams(protocol string) []string {
	if p, ok := lookupProto(protocol); ok {
		return p.params
	}
	var out []string
	for _, p := range deployProtos {
		for _, k := range p.params {
			if !has(out, k) {
				out = append(out, k)
			}
		}
	}
	return out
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
	}
	return ""
}
