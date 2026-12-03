// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"strconv"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

// legacyValidate is the v1.2.0 (cb2385a) flat DeployRequest.Validate,
// copied verbatim as the reference for the B1 dispatch table.
func legacyValidate(r DeployRequest) string {
	host, port, cut := strings.Cut(r.Dest, ":")
	dp, err := strconv.Atoi(port)
	switch {
	case r.VPSID < 1 || r.VPSID > 1<<31-1:
		return "vps_id"
	case r.Mode != "":
		return legacyCleanup(r)
	case r.Protocol != DeployProtocol && r.Protocol != DeployHy2:
		return "protocol"
	case r.Port != 443 && (r.Port < 1024 || r.Port > 65535):
		return "port"
	case r.Protocol == DeployHy2:
		if r.SNI != "" && !hy2Name(r.SNI) {
			return "sni"
		}
		if r.Dest != "" {
			return "dest"
		}
	case !validHost(r.SNI):
		return "sni"
	case !cut || !validHost(host) || err != nil || dp < 1 || dp > 65535 || strconv.Itoa(dp) != port:
		return "dest"
	}
	switch {
	case !reNodeName.MatchString(r.NodeName):
		return "node_name"
	case !has(intent.Regions, r.Region):
		return "region"
	}
	return ""
}

func legacyCleanup(r DeployRequest) string {
	switch {
	case r.Mode == CleanupUninstall:
		if r.Protocol != "" {
			return "protocol"
		}
	case r.Mode != CleanupRemove:
		return "mode"
	case r.Protocol != DeployProtocol && r.Protocol != DeployHy2:
		return "protocol"
	}
	if r.Port != 0 || r.SNI != "" || r.Dest != "" || r.NodeName != "" || r.Region != "" || r.AutoImport {
		return "mode"
	}
	return ""
}

// B1 item 3: the per-protocol dispatch table answers exactly like the flat
// v1.2.0 validator over the full cross product of field cases.
func TestDeployDispatchMatchesLegacyValidator(t *testing.T) {
	ids := []int{0, 7, 1<<31 - 1, 1 << 31}
	protos := []string{"vless-reality", "hysteria2", ReservedWSTLS, "anytls", "", "VLESS-REALITY"}
	ports := []int{0, 80, 443, 1023, 1024, 8443, 65535, 65536}
	snis := []string{"", "www.example.com", "edge.example.com", "Edge.example.com", "cert.example.com", "192.0.2.4", "a b", "x"}
	dests := []string{"", "www.example.com:443", "www.example.com", "www.example.com:0", "www.example.com:0443", "bad host:443", "www.example.com:65536"}
	names := []string{"jp1", "jp 1", ""}
	regions := []string{"JP", "XX"}
	modes := []string{"", "remove", "uninstall", "purge"}
	n := 0
	for _, id := range ids {
		for _, pr := range protos {
			for _, po := range ports {
				for _, s := range snis {
					for _, d := range dests {
						for _, nm := range names {
							for _, rg := range regions {
								for _, md := range modes {
									r := DeployRequest{VPSID: id, Protocol: pr, Port: po, SNI: s, Dest: d, NodeName: nm, Region: rg, Mode: md}
									if got, want := r.Validate(), legacyValidate(r); got != want {
										t.Fatalf("%+v: dispatch %q, legacy %q", r, got, want)
									}
									n++
								}
							}
						}
					}
				}
			}
		}
	}
	for _, md := range []string{"remove", "uninstall"} { // cleanup with only the required keys
		for _, pr := range protos {
			r := DeployRequest{VPSID: 7, Protocol: pr, Mode: md}
			if got, want := r.Validate(), legacyValidate(r); got != want {
				t.Fatalf("%+v: dispatch %q, legacy %q", r, got, want)
			}
		}
	}
	if n < 100000 {
		t.Fatalf("only %d cases", n)
	}
}

// The table is closed: the B2 slot is reserved, not registered.
func TestDeployDispatchTableClosedAndB2Reserved(t *testing.T) {
	if got := strings.Join(DeployProtocols(), ","); got != "hysteria2,vless-reality" {
		t.Fatalf("protocols %s", got)
	}
	if _, ok := lookupProto(ReservedWSTLS); ok {
		t.Fatal("vless-ws-tls must not be registered before B2")
	}
	for _, p := range []string{"hysteria2", "vless-reality", ReservedWSTLS, "x"} {
		if got := strings.Join(DeployProtoParams(p), ","); got != "sni,dest" {
			t.Fatalf("%s params %s", p, got)
		}
	}
	r := DeployRequest{VPSID: 7, Protocol: ReservedWSTLS, Port: 443, SNI: "www.example.com", Dest: "www.example.com:443", NodeName: "jp1", Region: "JP"}
	if r.Validate() != "protocol" {
		t.Fatal("reserved protocol accepted")
	}
	if _, ok := renderCommand(r); ok {
		t.Fatal("reserved protocol rendered")
	}
	if (DeployRequest{VPSID: 7, Protocol: ReservedWSTLS, Mode: CleanupRemove}).Validate() != "protocol" {
		t.Fatal("reserved protocol removable")
	}
}
