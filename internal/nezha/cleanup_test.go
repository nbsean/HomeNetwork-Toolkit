package nezha

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// B4: task_start_vps_cleanup core (closed request, fixed template, parsed
// result) against the synthetic deploy panel.

func cl(mode, proto string) DeployRequest {
	return DeployRequest{VPSID: 7, Mode: mode, Protocol: proto}
}

func runCleanup(t *testing.T, r DeployRequest, dp *deployPanel) (DeployOutcome, []byte) {
	t.Helper()
	pat := []byte(deployTok)
	out := Deploy(context.Background(), DeploySpec{Req: r, PAT: pat, Script: []byte("#!/bin/sh\necho ok\n"), Call: dp.call,
		Pull: PullSpec{URL: testURL, Whitelist: []int{7}}})
	return out, pat
}

func TestCleanupValidateClosedSet(t *testing.T) {
	for _, c := range []struct {
		r    DeployRequest
		want string
	}{
		{cl("remove", "hysteria2"), ""},
		{cl("remove", "vless-reality"), ""},
		{cl("uninstall", ""), ""},
		{cl("uninstall", "hysteria2"), "protocol"},
		{cl("remove", ""), "protocol"},
		{cl("remove", "anytls"), "protocol"},
		{cl("remove", "x';id;'"), "protocol"},
		{cl("Remove", "hysteria2"), "mode"},
		{DeployRequest{VPSID: 0, Mode: "remove", Protocol: "hysteria2"}, "vps_id"},
		{DeployRequest{VPSID: 7, Mode: "uninstall", SNI: "a.example"}, "mode"},
		{DeployRequest{VPSID: 7, Mode: "uninstall", AutoImport: true}, "mode"},
	} {
		if got := c.r.Validate(); got != c.want {
			t.Fatalf("%+v: %q want %q", c.r, got, c.want)
		}
	}
	r := cl("remove", "hysteria2")
	back, ok := ParseDeployParams(r.Params())
	if !ok || back != r || len(r.Params()) != 9 {
		t.Fatalf("%+v", back)
	}
	p := r.Params()
	delete(p, "mode")
	if _, ok := ParseDeployParams(p); ok {
		t.Fatal("cleanup params without mode accepted as a deploy")
	}
}

func TestCleanupCommandTemplateAndResult(t *testing.T) {
	dp := goodDeployPanel()
	dp.exec.Out = "homenet-deploy: export written\nhomenet-deploy: done\n"
	out, pat := runCleanup(t, cl("remove", "hysteria2"), dp)
	if out.ResultCode != CleanupOK || !zeroed(pat) {
		t.Fatalf("%+v", out)
	}
	// S2-A: the staged script reaches RemoteScript only through the mv -f.
	want := "server.exec|mv -f '/var/lib/homenet-deploy/deploy-node.sh.new' '/var/lib/homenet-deploy/deploy-node.sh' && " +
		"exec '/var/lib/homenet-deploy/deploy-node.sh' --remove 'hysteria2' --vps-id '7'"
	if strings.Join(dp.calls, ",") != "meta.whoami,tools/list,fs.write,"+want || dp.wrote != RemoteScript+StageSuffix {
		t.Fatalf("calls %v (no pull) wrote %q", dp.calls, dp.wrote)
	}
	b, _ := json.Marshal(out.Data)
	if string(b) != `{"export_deleted":false,"export_nodes_left":1,"mode":"remove","protocol":"hysteria2","removed":["hysteria2"]}` {
		t.Fatalf("data %s", b)
	}

	dp = goodDeployPanel()
	// B2 (T-C): the script also reports the third protocol it did not find
	dp.exec.Out = "homenet-deploy: nothing to remove for vless-reality\nhomenet-deploy: nothing to remove for vless-ws-tls\nhomenet-deploy: done\n"
	out, _ = runCleanup(t, cl("uninstall", ""), dp)
	b, _ = json.Marshal(out.Data)
	if dp.calls[3] != "server.exec|"+installPrefix(RemoteScript)+"exec '/var/lib/homenet-deploy/deploy-node.sh' --uninstall" ||
		string(b) != `{"export_deleted":true,"export_nodes_left":0,"mode":"uninstall","protocol":null,"removed":["hysteria2","shared"]}` {
		t.Fatalf("%v %s", dp.calls, b)
	}

	dp = goodDeployPanel()
	dp.exec.Out = "homenet-deploy: last node removed: export deleted\nhomenet-deploy: done\n"
	out, _ = runCleanup(t, cl("remove", "vless-reality"), dp)
	if out.Data["export_deleted"] != true || out.Data["export_nodes_left"] != 0 {
		t.Fatalf("%v", out.Data)
	}
	// B2: with three protocols the script reports the nodes left
	dp = goodDeployPanel()
	dp.exec.Out = "homenet-deploy: export nodes left: 2\nhomenet-deploy: export written\nhomenet-deploy: done\n"
	out, _ = runCleanup(t, cl("remove", "vless-ws-tls"), dp)
	if b, _ = json.Marshal(out.Data); string(b) != `{"export_deleted":false,"export_nodes_left":2,"mode":"remove","protocol":"vless-ws-tls","removed":["vless-ws-tls"]}` {
		t.Fatalf("%s", b)
	}
	dp = goodDeployPanel()
	dp.exec.Out = "homenet-deploy: nothing to remove for hysteria2\nhomenet-deploy: done\n"
	out, _ = runCleanup(t, cl("remove", "hysteria2"), dp)
	if b, _ = json.Marshal(out.Data); !strings.Contains(string(b), `"removed":[]`) || out.Data["export_nodes_left"] != nil {
		t.Fatalf("%s", b)
	}
}

func TestCleanupFailsClosed(t *testing.T) {
	dp := goodDeployPanel()
	dp.whoami["server_ids"] = []int{7, 8}
	out, pat := runCleanup(t, cl("uninstall", ""), dp)
	if out.ResultCode != DeployFailed || out.Reason != "pat_scope_multiple_servers" || !zeroed(pat) || out.Data != nil {
		t.Fatalf("%+v", out)
	}
	dp = goodDeployPanel()
	dp.exec = execResult{ExitCode: 1, ErrOut: "homenet-deploy: ERROR another cleanup is already running\n"}
	if out, _ = runCleanup(t, cl("uninstall", ""), dp); out.Reason != "remote_exit_1" || out.Stage != 3 {
		t.Fatalf("%+v", out)
	}
	dp = goodDeployPanel()
	if out, _ = runCleanup(t, DeployRequest{VPSID: 9, Mode: "uninstall"}, dp); out.Reason != "vps_not_whitelisted" || len(dp.calls) != 0 {
		t.Fatalf("%+v", out)
	}
	if out, _ = runCleanup(t, cl("remove", ""), dp); out.Reason != "request" || len(dp.calls) != 0 {
		t.Fatalf("%+v", out)
	}
}
