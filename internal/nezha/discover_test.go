// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"context"
	"os"
	"strings"
	"testing"
)

// v2.2.0: task_start_vps_discover core (closed request, fixed template, own
// script path and marker, stage 4 read with the deploy PAT, validated and
// cached, nothing imported).

func ds(region string) DeployRequest {
	return DeployRequest{VPSID: 7, Mode: DiscoverMode, Region: region}
}

func TestDiscoverValidateParamsAndTemplate(t *testing.T) {
	for _, c := range []struct {
		r    DeployRequest
		want string
	}{
		{ds("US"), ""},
		{ds("JP"), ""},
		{ds(""), "region"},
		{ds("XX"), "region"},
		{ds("US';id;'"), "region"},
		{DeployRequest{VPSID: 7, Mode: DiscoverMode, Region: "US", Protocol: DeployHy2}, "mode"},
		{DeployRequest{VPSID: 7, Mode: DiscoverMode, Region: "US", Port: 443}, "mode"},
		{DeployRequest{VPSID: 7, Mode: DiscoverMode, Region: "US", AutoImport: true}, "mode"},
		{DeployRequest{VPSID: 7, Mode: DiscoverMode, Region: "US", Host: "a.example.com"}, "mode"},
		{DeployRequest{VPSID: 0, Mode: DiscoverMode, Region: "US"}, "vps_id"},
	} {
		if got := c.r.Validate(); got != c.want {
			t.Fatalf("%+v: %q want %q", c.r, got, c.want)
		}
	}
	if c := mustCmd(t, ds("US")); c != "exec '/var/lib/homenet-deploy/discover-nodes.sh' --vps-id '7' --region 'US'" {
		t.Fatalf("%q", c)
	}
	back, ok := ParseDeployParams(ds("US").Params())
	if !ok || back != ds("US") || len(ds("US").Params()) != 3 {
		t.Fatalf("%+v %v", back, ok)
	}
	p := ds("US").Params()
	p["port"] = "443"
	if _, ok := ParseDeployParams(p); ok {
		t.Fatal("extra key accepted")
	}
	if ds("US").ScriptPath() != DiscoverScriptRel || ds("US").remote() != RemoteDiscover || ds("US").done() != discoverDone {
		t.Fatal("script path / marker")
	}
}

func discFields(name, proto string) map[string]any {
	switch proto {
	case "anytls":
		return map[string]any{"name": name, "region": "US", "protocol": "anytls", "server": "198.51.100.9", "port": "8443",
			"password": "synthetic-password-0001", "sni": "fixture.example.com", "fingerprint": "chrome"}
	case "vmess":
		return map[string]any{"name": name, "region": "US", "protocol": "vmess", "server": "198.51.100.9", "port": "38080",
			"uuid": testUUID, "network": "ws", "path": "/vmws"}
	}
	f := nodeFields(name)
	f["region"] = "US"
	return f
}

func TestDiscoverReadsValidatesAndCachesWithDeployPAT(t *testing.T) {
	etc := t.TempDir()
	dp := discPanel()
	dp.exec.Out = "homenet-discover: node ex_vr_443 vless-reality 443 host:xray\n" +
		"homenet-discover: node dk_vm_38080 vmess 38080 docker:xray\n" +
		"homenet-discover: skip trojan 2443 unsupported_trojan_tcp_tls host:xray\n" +
		"homenet-discover: skip vless-reality 8443 public_key_not_derivable docker:sing-box\n" +
		"homenet-discover: exported 2\nhomenet-discover: done\n"
	dp.disc = string(exportDoc(t, 7, discFields("ex_vr_443", "vless-reality"), discFields("dk_vm_38080", "vmess")))
	pat := []byte(deployTok)
	out := Deploy(context.Background(), DeploySpec{Req: ds("US"), PAT: pat, Script: []byte("#!/bin/sh\necho ok\n"), Call: dp.call,
		Pull: PullSpec{Etc: etc, URL: testURL, Whitelist: []int{7}}})
	if out.ResultCode != DiscoverOK || out.Stage != 4 || !zeroed(pat) || dp.wrote != RemoteDiscover+StageSuffix {
		t.Fatalf("%+v wrote=%s", out, dp.wrote)
	}
	if want := "server.exec|mv -f '/var/lib/homenet-deploy/discover-nodes.sh.new' '/var/lib/homenet-deploy/discover-nodes.sh' && " +
		"exec '/var/lib/homenet-deploy/discover-nodes.sh' --vps-id '7' --region 'US'"; dp.calls[3] != want {
		t.Fatalf("calls %v", dp.calls)
	}
	if len(dp.reads) != 1 || dp.reads[0] != DiscoveredPath {
		t.Fatalf("reads %v", dp.reads)
	}
	d := out.Data
	if d["exported"] != 2 || d["skipped"] != 2 {
		t.Fatalf("%v", d)
	}
	rs, _ := d["skip_reasons"].([]string)
	if strings.Join(rs, ",") != "unsupported,public_key_not_derivable" {
		t.Fatalf("reasons %v", rs)
	}
	e, rej, err := ReadDiscovered(etc, 7)
	if err != nil || rej != "" || len(e.Nodes) != 2 {
		t.Fatalf("cache %v %q %v", err, rej, e)
	}
	// the regular export cache is untouched (nothing imported, nothing pulled)
	if _, err := os.Stat(ExportFile(etc, 7)); !os.IsNotExist(err) {
		t.Fatal("export cache written by a discovery")
	}
	for _, tok := range dp.tokens {
		if tok != deployTok {
			t.Fatal("a call without the deploy PAT")
		}
	}
}

func TestDiscoverRejectsTaintedOrBrokenExport(t *testing.T) {
	good := string(exportDoc(t, 7, discFields("ex_at_8443", "anytls")))
	for name, body := range map[string]string{
		"private key":  strings.Replace(good, `"sni"`, `"privateKey":"x","sni"`, 1),
		"checksum":     strings.Replace(good, "synthetic-password-0001", "synthetic-password-0002", 1),
		"other vps":    string(exportDoc(t, 8, discFields("ex_at_8443", "anytls"))),
		"read error":   "",
		"bad protocol": string(exportDoc(t, 7, map[string]any{"name": "x", "region": "US", "protocol": "trojan", "server": "198.51.100.9", "port": "443", "password": "p"})),
	} {
		etc := t.TempDir()
		dp := discPanel()
		dp.exec.Out = "homenet-discover: node ex_at_8443 anytls 8443 host:sing-box\nhomenet-discover: exported 1\nhomenet-discover: done\n"
		dp.disc = body
		out := Deploy(context.Background(), DeploySpec{Req: ds("US"), PAT: []byte(deployTok), Script: []byte("#!/bin/sh\n"), Call: dp.call,
			Pull: PullSpec{Etc: etc, URL: testURL, Whitelist: []int{7}}})
		if out.ResultCode != DeployFailed || out.Stage != 4 {
			t.Fatalf("%s: %+v", name, out)
		}
		if _, err := os.Stat(DiscoveredFile(etc, 7)); !os.IsNotExist(err) {
			t.Fatalf("%s: rejected export cached", name)
		}
	}
}

func TestDiscoverNothingFoundClearsCacheAndSkipsRead(t *testing.T) {
	etc := t.TempDir()
	if err := writeDiscovered(etc, 7, exportDoc(t, 7, discFields("ex_at_8443", "anytls"))); err != nil {
		t.Fatal(err)
	}
	dp := discPanel()
	dp.exec.Out = "homenet-discover: skip vless 443 no_client host:xray\nhomenet-discover: exported 0\nhomenet-discover: done\n"
	out := Deploy(context.Background(), DeploySpec{Req: ds("US"), PAT: []byte(deployTok), Script: []byte("#!/bin/sh\n"), Call: dp.call,
		Pull: PullSpec{Etc: etc, URL: testURL, Whitelist: []int{7}}})
	if out.ResultCode != DiscoverOK || out.Data["exported"] != 0 || len(dp.reads) != 0 {
		t.Fatalf("%+v reads=%v", out, dp.reads)
	}
	if _, err := os.Stat(DiscoveredFile(etc, 7)); !os.IsNotExist(err) {
		t.Fatal("stale discovery cache kept")
	}
	// the deploy marker is not the discovery marker
	dp.exec.Out = "homenet-deploy: done\n"
	if out := Deploy(context.Background(), DeploySpec{Req: ds("US"), PAT: []byte(deployTok), Script: []byte("#!/bin/sh\n"), Call: dp.call,
		Pull: PullSpec{Etc: etc, URL: testURL, Whitelist: []int{7}}}); out.ResultCode != DeployFailed || out.Stage != 3 {
		t.Fatalf("%+v", out)
	}
}

func TestParseDiscoverOutClosedTokens(t *testing.T) {
	r := parseDiscoverOut("noise\nhomenet-discover: skip x 1 $(id) host:xray\nhomenet-discover: skip y 2 no_client docker:xray\n" +
		"homenet-discover: exported 99\nhomenet-discover: exported 3\n")
	if r.Skipped != 2 || r.Exported != 3 || strings.Join(r.Reasons, ",") != "unsupported,no_client" {
		t.Fatalf("%+v", r)
	}
}

// v2.3.2: discovery reads its result back with fs.read, so a token without
// nezha:server:read or a panel without fs.read fails at stage 1, before
// anything is written or run on the VPS.
func TestDiscoverPreflightNeedsReadScopeAndTool(t *testing.T) {
	dp := goodDeployPanel()
	dp.whoami["scopes"] = []string{"nezha:server:exec", "nezha:server:write"}
	r := runDeploy(t, t.TempDir(), DeployRequest{VPSID: 7, Region: "JP", Mode: DiscoverMode}, dp, goodPanel(t))
	if r.out.Reason != "pat_scope_insufficient" || touchedVPS(dp.calls) {
		t.Fatalf("no read scope: %+v %v", r.out, dp.calls)
	}
	dp = goodDeployPanel()
	dp.whoami["scopes"] = []string{"nezha:server:*"}
	dp.tools = []string{"meta.whoami", "fs.write", "server.exec"}
	r = runDeploy(t, t.TempDir(), DeployRequest{VPSID: 7, Region: "JP", Mode: DiscoverMode}, dp, goodPanel(t))
	if r.out.Reason != "tools_missing" || touchedVPS(dp.calls) {
		t.Fatalf("no fs.read: %+v %v", r.out, dp.calls)
	}
	// deploy itself still needs only exec + write
	dp = goodDeployPanel()
	dp.tools = []string{"meta.whoami", "fs.write", "server.exec"}
	if r := runDeploy(t, t.TempDir(), goodReq(), dp, goodPanel(t)); r.out.ResultCode != DeployOK {
		t.Fatalf("deploy without fs.read: %+v", r.out)
	}
}

// discPanel is goodDeployPanel with the read scope discovery needs (v2.3.2).
func discPanel() *deployPanel {
	dp := goodDeployPanel()
	dp.whoami["scopes"] = []string{"nezha:server:exec", "nezha:server:write", "nezha:server:read"}
	return dp
}
