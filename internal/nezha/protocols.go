// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

// DeployWSTLS identifies VLESS over WebSocket or XHTTP with TLS.
const DeployWSTLS = "vless-ws-tls"

var deployProtos = []string{DeployHy2, DeployProtocol, DeployWSTLS}

// DeployProtocols is the closed protocol set (Contract v3 capabilities.vps_protocols).
func DeployProtocols() []string {
	return append([]string(nil), deployProtos...)
}

// deployPortOK: 443, or an unprivileged port (shared with the node-status checks).
func deployPortOK(p int) bool { return p == 443 || (p >= 1024 && p <= 65535) }
