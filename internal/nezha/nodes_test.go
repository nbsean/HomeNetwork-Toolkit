// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// v2.3.0: task_start_vps_nodes core (closed actions and options, fixed
// template, own script path and marker, closed result tokens).

func nr(action string, kv ...string) DeployRequest {
	o := NodeOptions{}
	for i := 0; i+1 < len(kv); i += 2 {
		o[kv[i]] = kv[i+1]
	}
	return NodesRequest(7, action, o)
}

func TestNodesValidateClosedSet(t *testing.T) {
	for _, c := range []struct {
		r    DeployRequest
		want string
	}{
		{nr("list"), ""},
		{nr("upgrade"), ""},
		{nr("install-docker"), "action"},
		{nr("add", "method", "host", "proto", "hysteria2", "name", "h1", "region", "US", "port", "8443"), ""},
		{nr("add", "method", "vm", "proto", "anytls", "name", "a1", "region", "US"), "method"},
		{nr("add", "proto", "anytls", "name", "a1", "region", "US"), ""},
		{nr("add", "proto", "vless-reality", "name", "r1", "region", "JP", "sni", "www.example.com", "dest", "www.example.com:443", "port", "8443"), ""},
		{nr("add", "proto", "vless-ws-tls", "name", "w1", "region", "HK", "host", "edge.example.com", "path", "/a1", "transport", "xhttp"), ""},
		{nr("edit", "name", "a1", "rotate", "yes"), ""},
		{nr("remove", "name", "a1"), ""},
		{nr("takeover", "name", "ex_vr_443"), ""},
		{nr("takeover", "source", "ex_vr_443"), "source"},
		{nr("restore", "name", "tvr_443"), ""},
		{nr("front", "port", "9443"), ""},
		{nr("bogus"), "action"},
		{nr("upgrade", "name", "a1"), "name"},
		{nr("add", "rotate", "yes"), "rotate"},
		{nr("add"), "proto"},
		{nr("add", "proto", "anytls"), "name"},
		{nr("add", "proto", "anytls", "name", "a1"), "region"},
		{nr("add", "proto", "vmess", "name", "a1", "region", "US"), "proto"},
		{nr("edit", "host", "edge.example.com"), "host"},
		{nr("edit", "port", "8443", "sni", "www.example.com", "dest", "www.example.com:443", "region", "US"), "name"},
		{nr("edit"), "name"},
		{nr("remove"), "name"},
		{nr("takeover"), "name"},
		{nr("restore"), "name"},
		{nr("front"), "port"},
		{nr("front", "name", "a1"), "name"},
		{nr("add", "proto", "socks", "name", "a1", "region", "US"), "proto"},
		{nr("add", "proto", "anytls", "name", "A-1", "region", "US"), "name"},
		{nr("add", "proto", "anytls", "name", "a1", "region", "US", "port", "80"), "port"},
		{nr("add", "proto", "anytls", "name", "a1", "region", "US", "port", "0443"), "port"},
		{nr("add", "proto", "anytls", "name", "a1", "region", "US", "sni", "x';id;'.com"), "sni"},
		{nr("add", "proto", "anytls", "name", "a1", "region", "US", "sni", "acme.example.com"), "sni"},
		{nr("add", "proto", "vless-ws-tls", "name", "w1", "region", "US", "host", "edge.example.com", "path", "/a/../b", "transport", "ws"), "path"},
		{nr("edit", "name", "a1", "rotate", "no"), "rotate"},
		{nr("remove", "name", "a1", "port", "443"), "port"},
		{nr("takeover", "name", "ex_vr_443;id"), "name"},
		{nr("list", "x", "1"), "x"},
		{DeployRequest{VPSID: 7, NodeAction: "list"}, "mode"},
	} {
		if got := c.r.Validate(); got != c.want {
			t.Fatalf("%s %q: %q want %q", c.r.NodeAction, c.r.NodeArgs, got, c.want)
		}
	}
}

func TestNodesTemplateParamsRoundTrip(t *testing.T) {
	r := nr("add", "proto", "vless-reality", "name", "r1", "region", "JP", "sni", "www.example.com", "dest", "www.example.com:443")
	want := "exec '/var/lib/homenet-deploy/node-manager.sh' add --vps-id '7' --dest 'www.example.com:443' --name 'r1' --proto 'vless-reality' --region 'JP' --sni 'www.example.com'"
	if c := mustCmd(t, r); c != want {
		t.Fatalf("%q", c)
	}
	back, ok := ParseDeployParams(r.Params())
	if !ok || back != r {
		t.Fatalf("%+v %v", back, ok)
	}
	p := r.Params()
	p["opt.port"] = "80"
	if _, ok := ParseDeployParams(p); ok {
		t.Fatal("bad option accepted after round trip")
	}
	p = r.Params()
	p["extra"] = "1"
	if _, ok := ParseDeployParams(p); ok {
		t.Fatal("unknown key accepted")
	}
	if script := r.script(); r.ScriptPath() != NodesScriptRel || script == nil || script.remote != RemoteNodes || script.marker != nodesDone {
		t.Fatal("script path / marker")
	}
	if got := (NodesResult{Events: []string{"removed a1", "removed b2", "node x anytls 443 running", "removed"}}).RemovedNames(); strings.Join(got, ",") != "a1,b2" {
		t.Fatalf("removed names %v", got)
	}
}

func TestNodesRunUploadsScriptAndParsesClosedResult(t *testing.T) {
	dp := goodDeployPanel()
	dp.exec.Out = "homenet-nodes: node a1 anytls 443 running\n" +
		"homenet-nodes: front tcp/443 routes=2\n" +
		"homenet-nodes: firewall opened 443/tcp ufw\n" +
		"homenet-nodes: cloud_firewall_hint 443/tcp\n" +
		"homenet-nodes: hint reality_target_cdn a1 cloudflare\n" +
		"homenet-nodes: hint other x y\n" +
		"homenet-nodes: node $(id) evil\n" +
		"homenet-nodes: exported 3\n" +
		"homenet-nodes: done\n"
	// the fake panel accepts the nodes staging path
	pat := []byte(deployTok)
	out := Deploy(context.Background(), DeploySpec{Req: nr("add", "proto", "anytls", "name", "a1", "region", "US"), PAT: pat,
		Script: []byte("#!/bin/sh\n"), Call: dp.call, Pull: PullSpec{URL: testURL, Whitelist: []int{7}}})
	if out.ResultCode != NodesOK || !zeroed(pat) || dp.wrote != RemoteNodes+StageSuffix {
		t.Fatalf("%+v wrote=%s", out, dp.wrote)
	}
	if !strings.HasSuffix(dp.calls[3], "exec '/var/lib/homenet-deploy/node-manager.sh' add --vps-id '7' --name 'a1' --proto 'anytls' --region 'US'") {
		t.Fatalf("calls %v", dp.calls)
	}
	d := out.Data
	ev, _ := d["events"].([]string)
	if strings.Join(ev, "|") != "node a1 anytls 443 running|front tcp/443 routes=2|firewall opened 443/tcp ufw" || d["exported"] != 3 {
		t.Fatalf("%v", d)
	}
	if nt, _ := d["notices"].([]string); len(nt) != 1 || nt[0] != "reality_target_cdn a1 cloudflare" {
		t.Fatalf("notices %v", d)
	}
	if h, _ := d["cloud_firewall_hint"].([]string); len(h) != 1 || h[0] != "443/tcp" {
		t.Fatalf("hints %v", d)
	}
	var stages []int
	record := func(stage int) { stages = append(stages, stage) }
	spec := DeploySpec{Req: nr("list"), PAT: []byte(deployTok), Script: []byte("#!/bin/sh\n"), Call: dp.call,
		Pull: PullSpec{URL: testURL, Whitelist: []int{7}}, ListStage: record}
	if got := Deploy(context.Background(), spec); got.ResultCode != NodesOK || !slices.Equal(stages, []int{1, 2, 3, 4}) {
		t.Fatalf("list stages: %v", stages)
	}
	stages = nil
	dp.exec.Out = "homenet-deploy: done\n"
	if out := Deploy(context.Background(), DeploySpec{Req: nr("list"), PAT: []byte(deployTok), Script: []byte("#!/bin/sh\n"), Call: dp.call,
		Pull: PullSpec{URL: testURL, Whitelist: []int{7}}, ListStage: record}); out.ResultCode != DeployFailed || out.Stage != 3 || !slices.Equal(stages, []int{1, 2, 3}) {
		t.Fatalf("wrong marker accepted: %+v", out)
	}
}

func TestListPermissionTimings(t *testing.T) {
	for _, denied := range []bool{false, true} {
		panel := goodDeployPanel()
		if denied {
			panel.whoami["server_ids"] = []int{}
		}
		var timings []string
		logf := func(message string) {
			if strings.HasPrefix(message, "permission check:") {
				timings = append(timings, message)
			}
		}
		out := Deploy(context.Background(), DeploySpec{
			Req: nr("list"), PAT: []byte(deployTok), Script: []byte("#!/bin/sh\n"),
			Call: panel.call, Pull: PullSpec{URL: testURL, Whitelist: []int{7}}, Log: logf,
		})
		if len(timings) == 0 || !regexp.MustCompile(`^permission check: token scope [0-9]+ ms$`).MatchString(timings[0]) {
			t.Fatal("missing or unexpected scope timing")
		}
		if denied {
			if out.Reason != "pat_scope_unbounded" || len(timings) != 1 || slices.Contains(panel.calls, "tools/list") {
				t.Fatal("continued after failed authorization")
			}
		} else if out.ResultCode != NodesOK || len(timings) != 2 || !regexp.MustCompile(`^permission check: available tools [0-9]+ ms$`).MatchString(timings[1]) {
			t.Fatal("missing or unexpected tool timing")
		}
	}
}

func TestPairedNodeCheck(t *testing.T) {
	v := VPS{Status: StatusOnline, ExportFresh: true, Export: &ExportMeta{Digest: "x"}, Nodes: &NodesStatus{ExportSHA: "x", Nodes: []NodeStatus{{Name: "a", State: "active", CertExpires: 101}}}}
	if v.nodeCheck("a", 100) != "running" || v.nodeCheck("b", 100) != "unknown" || v.nodeCheck("a", 101) != "certificate" {
		t.Fatal("status or expiry")
	}
	v.Nodes.Nodes[0].State = "stopped"
	if v.nodeCheck("a", 100) != "inactive" {
		t.Fatal("status")
	}
	v.Nodes.ExportSHA = "y"
	if v.nodeCheck("a", 100) != "unknown" {
		t.Fatal("unmatched status")
	}
	v.Nodes.ExportSHA = "x"
	v.ExportFresh = false
	if v.nodeCheck("a", 100) != "unknown" {
		t.Fatal("stale status")
	}
}

func TestNodeImportRequiresSameBatchAndMembership(t *testing.T) {
	v := VPS{ExportFresh: true, Status: StatusOnline,
		Export: &ExportMeta{Digest: "x", Nodes: []NodeMeta{{Name: "a", Protocol: "vmess"}}},
		Nodes: &NodesStatus{ExportSHA: "x", Nodes: []NodeStatus{
			{Name: "a", Protocol: "vmess-ws", Source: "docker", State: "running"},
			{Name: "b", Protocol: "anytls", Source: "host", State: "active", ExportLimited: true},
			{Name: "c", Protocol: "ss2022", Source: "host", State: "active"},
		}}}
	if v.nodeImport("a") != "ready" || v.nodeImport("b") != "unknown" || v.nodeImport("c") != "display" {
		t.Fatal("invalid import availability")
	}
	v.Export.Nodes = append(v.Export.Nodes, make([]NodeMeta, MaxExportNodes-1)...)
	if v.nodeCheck("b", 100) != "running" || v.nodeImport("b") != "limited" {
		t.Fatal("health and export availability confused")
	}
	v.Export.Nodes[0].Protocol = "anytls"
	if v.nodeImport("a") != "unknown" {
		t.Fatal("protocol mismatch")
	}
	v.Nodes.ExportSHA = "y"
	if v.nodeImport("b") != "unknown" {
		t.Fatal("unpaired import")
	}
}

func TestUpgradeChecksOnlyAffectedPairedNodes(t *testing.T) {
	v := VPS{ExportFresh: true, Status: StatusOnline,
		Export: &ExportMeta{Digest: "a", Nodes: []NodeMeta{{Name: "n1", Protocol: "anytls"}, {Name: "n2", Protocol: "hysteria2"}}},
		Nodes: &NodesStatus{ExportSHA: "a", Nodes: []NodeStatus{
			{Name: "n1", Protocol: "anytls", Source: "host", State: "active", Version: "1.2", CertExpires: 101},
			{Name: "n2", Protocol: "hysteria2", Source: "docker", State: "exited", Version: "outdated", CertExpires: 100},
		}}}
	events := []string{"node n1 upgraded 1.2", "node n2 upgrade_failed_rolled_back", "node n3 current",
		"node n4 skipped_cleanup_failed", "node missing upgraded 1.2", "node a/b upgraded 1.2"}
	out := v.upgradeChecks(events, 100)
	if len(out) != 3 || out[0]["process"] != "running" || out[0]["cert"] != "unexpired" ||
		out[1]["process"] != "inactive" || out[1]["cert"] != "certificate" || out[2]["process"] != "unknown" {
		t.Fatal(out)
	}
	for i, want := range []string{"running", "inactive"} {
		node, meta := &v.Nodes.Nodes[i], &v.Export.Nodes[i]
		np, mp := node.Protocol, meta.Protocol
		node.Protocol, meta.Protocol = "vmess-ws", "vmess"
		if v.upgradeChecks(events, 100)[i]["process"] != want {
			t.Fatal("VMess-WS upgrade or rollback not recognized")
		}
		node.Protocol, meta.Protocol = np, mp
	}
	n := &v.Nodes.Nodes[0]
	n.VerifyPending = true
	if v.upgradeChecks(events, 100)[0]["cert"] != "pending" {
		t.Fatal("pending handshake reported as verified")
	}
	n.VerifyPending = false
	n.CertExpires = 0
	if v.upgradeChecks(events, 100)[0]["cert"] != "unknown" {
		t.Fatal("missing certificate expiry reported valid")
	}
	n.RenewResult = "client_failed"
	if v.upgradeChecks(events, 100)[0]["cert"] != "certificate" {
		t.Fatal("failed renewal overlooked")
	}
	if len(v.upgradeChecks(append(events, events[0]), 100)) != 0 {
		t.Fatal("repeated events must not confirm two upgrades")
	}
	for _, modify := range []func(){
		func() { v.ExportFresh = false },
		func() { v.Nodes.ExportSHA = "b" },
		func() { v.Status = StatusUnknown },
		func() { n.Source = "third" },
		func() { n.Version = "outdated" },
		func() { n.Protocol = "vmess" },
		func() { v.Nodes.Nodes = append(v.Nodes.Nodes, *n) },
	} {
		old := *n
		modify()
		if v.upgradeChecks(events, 100)[0]["process"] != "unknown" {
			t.Fatal("invalid evidence")
		}
		v.ExportFresh, v.Nodes.ExportSHA, v.Status, *n = true, "a", StatusOnline, old
	}
}
