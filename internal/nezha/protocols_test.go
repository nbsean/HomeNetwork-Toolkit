// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"slices"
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
	case !slices.Contains(intent.Regions, r.Region):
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
	protos := []string{"vless-reality", "hysteria2", "anytls", "", "VLESS-REALITY"} // B2: vless-ws-tls has its own test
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

// v1.3 B2: the table is closed and now holds the vless-ws-tls row.
func TestDeployDispatchTableWSTLS(t *testing.T) {
	if got := strings.Join(DeployProtocols(), ","); got != "hysteria2,vless-reality,vless-ws-tls" {
		t.Fatalf("protocols %s", got)
	}
	for p, want := range map[string]string{"hysteria2": "sni,dest", "vless-reality": "sni,dest", DeployWSTLS: "host,path,transport", "x": "sni,dest,host,path,transport"} {
		keys, known := DeployProtoParams(p)
		if got := strings.Join(keys, ","); got != want || known != (p != "x") {
			t.Fatalf("%s params %s %v", p, got, known)
		}
	}
	ok := DeployRequest{VPSID: 7, Protocol: DeployWSTLS, Port: 443, Host: "edge.example.net", Path: "/edge-a1", Transport: "ws", NodeName: "jp3", Region: "JP"}
	if f := ok.Validate(); f != "" {
		t.Fatalf("valid ws-tls request: %s", f)
	}
	cmd, good := renderCommand(ok)
	if want := "exec '/var/lib/homenet-deploy/deploy-node.sh' --protocol 'vless-ws-tls' --port '443' --host 'edge.example.net' --path '/edge-a1' --transport 'ws' --node-name 'jp3' --region 'JP' --vps-id '7'"; !good || cmd != want {
		t.Fatalf("command %q", cmd)
	}
	x := ok
	x.Transport, x.Path = "xhttp", "/"
	if x.Validate() != "" {
		t.Fatal("xhttp / root path refused")
	}
	if p, ok2 := ParseDeployParams(ok.Params()); !ok2 || p != ok {
		t.Fatalf("task-file round trip %+v", p)
	}
	for _, c := range []struct {
		mut  func(*DeployRequest)
		want string
	}{
		{func(r *DeployRequest) { r.Port = 80 }, "port"},
		{func(r *DeployRequest) { r.SNI = "www.example.com" }, "sni"},
		{func(r *DeployRequest) { r.Dest = "www.example.com:443" }, "dest"},
		{func(r *DeployRequest) { r.Host = "" }, "host"},
		{func(r *DeployRequest) { r.Host = "Edge.example.net" }, "host"},
		{func(r *DeployRequest) { r.Host = "192.0.2.1" }, "host"},
		{func(r *DeployRequest) { r.Host = "single" }, "host"},
		{func(r *DeployRequest) { r.Host = "cert.example.net" }, "host"},
		{func(r *DeployRequest) { r.Host = "a';id;'.example.net" }, "host"},
		{func(r *DeployRequest) { r.Path = "" }, "path"},
		{func(r *DeployRequest) { r.Path = "edge" }, "path"},
		{func(r *DeployRequest) { r.Path = "/a b" }, "path"},
		{func(r *DeployRequest) { r.Path = "/a/../b" }, "path"},
		{func(r *DeployRequest) { r.Path = "/a?x" }, "path"},
		{func(r *DeployRequest) { r.Path = "/'x" }, "path"},
		{func(r *DeployRequest) { r.Path = "/Key" }, "path"},
		{func(r *DeployRequest) { r.Path = "/" + strings.Repeat("a", 64) }, "path"},
		{func(r *DeployRequest) { r.Transport = "" }, "transport"},
		{func(r *DeployRequest) { r.Transport = "grpc" }, "transport"},
		{func(r *DeployRequest) { r.Transport = "WS" }, "transport"},
		{func(r *DeployRequest) { r.NodeName = "jp 3" }, "node_name"},
	} {
		r := ok
		c.mut(&r)
		if got := r.Validate(); got != c.want {
			t.Fatalf("%+v: %q, want %q", r, got, c.want)
		}
		if _, good := renderCommand(r); good {
			t.Fatalf("%+v rendered", r)
		}
	}
	// the ws-tls fields never ride on another protocol
	for _, p := range []string{DeployProtocol, DeployHy2} {
		r := DeployRequest{VPSID: 7, Protocol: p, Port: 8443, SNI: "www.example.com", Dest: "www.example.com:443", NodeName: "jp1", Region: "JP", Path: "/x"}
		if p == DeployHy2 {
			r.SNI, r.Dest = "", ""
		}
		if r.Validate() != "path" {
			t.Fatalf("%s with path accepted", p)
		}
	}
	rm := DeployRequest{VPSID: 7, Protocol: DeployWSTLS, Mode: CleanupRemove}
	if rm.Validate() != "" {
		t.Fatal("vless-ws-tls not removable")
	}
	if cmd, _ := renderCommand(rm); cmd != "exec '/var/lib/homenet-deploy/deploy-node.sh' --remove 'vless-ws-tls' --vps-id '7'" {
		t.Fatalf("remove command %q", cmd)
	}
	rm.Host = "edge.example.net"
	if rm.Validate() != "mode" {
		t.Fatal("cleanup with a deploy field accepted")
	}
}
