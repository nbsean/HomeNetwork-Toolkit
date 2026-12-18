// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"strings"
	"testing"
)

// v2.3.0: status.v1.json version 2 (every node, groups, forms) is closed.
const goodStatus = `{"schema":"homenet.node-status","version":2,"vps_id":7,"generated_at":"2026-12-07T00:00:00Z","front_port":443,
"firewall":"ufw","images":{"xray":"26.11.9"},
"nodes":[{"name":"r1","protocol":"vless-reality","port":443,"transport":"tcp","shared":true,"source":"docker","engine":"xray","version":"26.11.9","state":"running","group":"","actions":["edit","remove"],"blocked":{}},
 {"name":"ex_vm_38080","protocol":"vmess","port":38080,"transport":"tcp","shared":false,"source":"third","engine":"xray","version":"","state":"running","group":"g0123456789","actions":["remove"],"blocked":{"edit":"variant_not_supported","takeover":"variant_not_supported"}}],
"groups":[{"id":"g0123456789","type":"systemd","kind":"xray","members":["ex_vm_38080"],"others":[{"protocol":"trojan","port":"2443"}],"state":"running"}],
"forms":{"methods":[{"id":"docker","label":{"zh":"Docker","en":"Docker"},"note":{"zh":"说明","en":"note"},"protocols":[{"id":"anytls","label":{"zh":"AnyTLS","en":"AnyTLS"},
 "fields":[{"key":"name","type":"name","required":true,"label":{"zh":"节点名","en":"Node name"}},{"key":"transport","type":"enum","required":true,"options":["ws","xhttp"],"label":{"zh":"传输","en":"Transport"}}]}]}],
 "edit":{"anytls":[{"key":"port","type":"port","required":false,"label":{"zh":"端口","en":"Port"}}]}}}`

func TestParseStatusV2(t *testing.T) {
	s, ok := ParseStatus([]byte(goodStatus), 7)
	if !ok || len(s.Nodes) != 2 || len(s.Groups) != 1 || s.Forms == nil || s.Nodes[1].Blocked["edit"] != "variant_not_supported" {
		t.Fatalf("%v %+v", ok, s)
	}
	rawFlags := strings.Replace(goodStatus, `"source":"docker"`, `"source":"docker","export_limited":true,"verify_pending":true`, 1)
	if flagged, ok := ParseStatus([]byte(rawFlags), 7); !ok || !flagged.Nodes[0].VerifyPending || !flagged.Nodes[0].ExportLimited {
		t.Fatal("lost verification or export limits")
	}
	for _, bad := range []struct{ from, to string }{
		{`"source":"docker"`, `"source":"docker","export_limited":"true"`},
		{`"source":"docker"`, `"source":"docker","verify_pending":1`},
		{`"version":2`, `"version":1`},
		{`"vps_id":7`, `"vps_id":8`},
		{`"source":"docker"`, `"source":"panel"`},
		{`"protocol":"vmess"`, `"protocol":"unknown"`},
		{`"id":"anytls"`, `"id":"vmess"`},
		{`"actions":["edit","remove"]`, `"actions":["edit","rm -rf"]`},
		{`"type":"enum"`, `"type":"script"`},
		{`"key":"transport"`, `"key":"password"`},
		{`"key":"transport"`, `"key":"method"`},
		{`"key":"transport"`, `"key":"proto"`},
		{`"label":{"zh":"节点名"`, `"label":{"zh":"<b>x</b>"`},
		{`"group":"g0123456789"`, `"group":"../x"`},
		{`"id":"docker"`, `"id":"podman"`},
	} {
		raw := strings.Replace(goodStatus, bad.from, bad.to, 1)
		if raw == goodStatus {
			t.Fatalf("fixture lacks %q", bad.from)
		}
		if _, ok := ParseStatus([]byte(raw), 7); ok {
			t.Fatalf("accepted with %q", bad.to)
		}
	}
}

func TestStatusFormKeysAndSize(t *testing.T) {
	for _, key := range []string{"name", "region", "port", "sni", "dest", "host", "path", "transport", "rotate"} {
		raw := strings.Replace(goodStatus, `"key":"name"`, `"key":"`+key+`"`, 1)
		if _, ok := ParseStatus([]byte(raw), 7); !ok {
			t.Errorf("rejected form key %q", key)
		}
	}
	raw := goodStatus + strings.Repeat(" ", (48<<10)-len(goodStatus))
	if _, ok := ParseStatus([]byte(raw), 7); !ok {
		t.Fatal("rejected status at 48 KiB")
	}
	if _, ok := ParseStatus([]byte(raw+" "), 7); ok {
		t.Fatal("accepted status over 48 KiB")
	}
}
