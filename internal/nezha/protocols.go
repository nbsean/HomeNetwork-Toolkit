// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

// The closed protocol set of the Nezha VPS feature. v3.0.0 retired the one-click
// deploy mode with its per-protocol request validators, so this file no longer
// renders or validates deploy requests. The set still decides which protocol
// names the cleanup modes accept (knownProto, used by validateCleanup) and is
// published for the console as capabilities.vps_protocols (Contract v3).
//
// vless-ws-tls (v1.3 B2: VLESS + WS/XHTTP + TLS behind a CDN) took the
// operator-supplied host, path and transport instead of sni / dest; its legacy
// host-side nodes are still managed and removed by the node-management actions.
const DeployWSTLS = "vless-ws-tls"

var deployProtos = []string{DeployHy2, DeployProtocol, DeployWSTLS}

// knownProto reports whether name is one of the closed protocol names.
func knownProto(name string) bool {
	for _, p := range deployProtos {
		if p == name {
			return true
		}
	}
	return false
}

// DeployProtocols is the closed protocol set (Contract v3 capabilities.vps_protocols).
func DeployProtocols() []string {
	return append([]string(nil), deployProtos...)
}

// deployPortOK: 443, or an unprivileged port (shared with the node-status checks).
func deployPortOK(p int) bool { return p == 443 || (p >= 1024 && p <= 65535) }
