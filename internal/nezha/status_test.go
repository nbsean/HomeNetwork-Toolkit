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
	for _, bad := range []struct{ from, to string }{
		{`"version":2`, `"version":1`},
		{`"vps_id":7`, `"vps_id":8`},
		{`"source":"docker"`, `"source":"panel"`},
		{`"actions":["edit","remove"]`, `"actions":["edit","rm -rf"]`},
		{`"type":"enum"`, `"type":"script"`},
		{`"key":"transport"`, `"key":"password"`},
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

// v4.0.0: stopped third-party rows with their archive preview, config-only
// candidates, archives and the bilingual labels the VPS supplies.
const goodStatusV4 = `{"schema":"homenet.node-status","version":2,"vps_id":7,"generated_at":"2026-12-07T00:00:00Z","front_port":443,
"firewall":"ufw","images":{"xray":"26.11.9"},
"nodes":[{"name":"ex_vm_1","protocol":"vmess","port":38080,"transport":"tcp","shared":false,"source":"third","engine":"xray",
 "version":"","state":"stopped","group":"g0123456789","actions":["takeover","ignore","archive"],"blocked":{"edit":"stopped"},
 "id":"0123456789abcdef","archive_preview":{"id":"a0123456789ab","members":["ex_vm_1"],"type":"systemd",
 "unit":"/etc/systemd/system/x.service","files":["/srv/x/config.json"],"warnings":[]}}],
"groups":[{"id":"g0123456789","type":"systemd","kind":"xray","members":["ex_vm_1"],"others":[],"state":"stopped"}],
"candidates":[{"source":"disk","file":"/srv/legacy.json","protocol":"vmess","port":12000,
 "reason":"no_runtime_or_owner_evidence","reason_text":{"zh":"无运行证据","en":"no runtime evidence"}}],
"archives":[{"id":"a0123456789ab","created_at":"2026-12-07T00:00:00Z","status":"archived","type":"systemd",
 "members":["ex_vm_1"],"files":2,"unit":"/etc/systemd/system/x.service"}],
"labels":{"candidates_title":{"zh":"仅配置候选","en":"Config-only candidates"},"archives_title":{"zh":"可恢复归档","en":"Recoverable archives"},
 "candidate":{"zh":"候选","en":"Candidate"},"archive":{"zh":"归档","en":"Archive"},"restore_archive":{"zh":"还原归档","en":"Restore archive"},
 "files":{"zh":"文件","en":"files"},"archive_hint":{"zh":"停止并归档","en":"stop and archive"},"restore_hint":{"zh":"移回原位置","en":"move back"}}}`

func TestParseStatusV4States(t *testing.T) {
	s, ok := ParseStatus([]byte(goodStatusV4), 7)
	if !ok || len(s.Nodes) != 1 || len(s.Candidates) != 1 || len(s.Archives) != 1 || s.Labels == nil ||
		s.Nodes[0].Preview == nil || s.Nodes[0].ID != "0123456789abcdef" ||
		s.Candidates[0].ReasonText.ZH != "无运行证据" || s.Archives[0].ID != "a0123456789ab" {
		t.Fatalf("%v %+v", ok, s)
	}
	for _, bad := range []struct{ from, to string }{
		{`"reason":"no_runtime_or_owner_evidence"`, `"reason":"<img>"`},
		{`"port":12000`, `"port":70000`},
		{`"id":"a0123456789ab","created_at"`, `"id":"x","created_at"`},
		{`"members":["ex_vm_1"],"type":"systemd"`, `"members":["ex_vm_1"],"type":"panel"`},
		{`"unit":"/etc/systemd/system/x.service","files"`, `"unit":"/etc/../x","files"`},
		{`"archive":{"zh":"归档"`, `"archive":{"zh":"<b>归档</b>"`},
		{`"actions":["takeover","ignore","archive"]`, `"actions":["takeover","unarchive"]`},
	} {
		raw := strings.Replace(goodStatusV4, bad.from, bad.to, 1)
		if raw == goodStatusV4 {
			t.Fatalf("fixture lacks %q", bad.from)
		}
		if _, ok := ParseStatus([]byte(raw), 7); ok {
			t.Fatalf("accepted with %q", bad.to)
		}
	}
}

func TestNodeLabelCaps(t *testing.T) {
	long := Label{ZH: "这是一个较长的说明", EN: strings.Repeat("a", 300)}
	if !labelLongOK(long) || labelOK(long) {
		t.Fatalf("long hint cap: long=%v short=%v", labelLongOK(long), labelOK(long))
	}
	if labelLongOK(Label{ZH: "x", EN: "<script>"}) {
		t.Fatal("long labels must keep the closed alphabet")
	}
}
