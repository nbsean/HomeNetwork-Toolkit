// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"strings"
	"testing"
)

// B3b: task_start_acme_renew core (closed request, fixed template, own
// script path and marker, parsed result, pin semantics).

func rn(host string, force bool) DeployRequest {
	return DeployRequest{VPSID: 7, Mode: RenewMode, Host: host, Force: force}
}

func TestRenewValidateParamsAndTemplate(t *testing.T) {
	for _, c := range []struct {
		r    DeployRequest
		want string
	}{
		{rn("", false), ""},
		{rn("edge.example.com", true), ""},
		{rn("Edge.example.com", false), "host"},
		{rn("x';id;'.com", false), "host"},
		{rn("acme.example.com", false), "host"},
		{DeployRequest{VPSID: 7, Mode: "uninstall", Force: true}, "mode"},
		{DeployRequest{VPSID: 0, Mode: RenewMode}, "vps_id"},
	} {
		if got := c.r.Validate(); got != c.want {
			t.Fatalf("%+v: %q want %q", c.r, got, c.want)
		}
	}
	for r, want := range map[DeployRequest]string{
		rn("", false):                "exec '/var/lib/homenet-deploy/acme-renew-v4.sh' renew",
		rn("edge.example.com", true): "exec '/var/lib/homenet-deploy/acme-renew-v4.sh' renew --host 'edge.example.com' --force",
	} {
		if c := mustCmd(t, r); c != want {
			t.Fatalf("%q", c)
		}
		back, ok := ParseDeployParams(r.Params())
		if !ok || back != r || len(r.Params()) != 4 {
			t.Fatalf("%+v %v", back, ok)
		}
	}
	p := rn("", false).Params()
	p["force"] = "yes"
	if _, ok := ParseDeployParams(p); ok {
		t.Fatal("bad force accepted")
	}
	if rn("", false).ScriptPath() != AcmeScriptRel || (DeployRequest{}).ScriptPath() != "" {
		t.Fatal("script path")
	}
}

func TestRenewDeployUploadsAcmeScriptAndParsesResult(t *testing.T) {
	leaf, ca := strings.Repeat("1a", 32), strings.Repeat("2b", 32)
	dp := goodDeployPanel()
	dp.exec.Out = "homenet-acme: certificate for edge.example.com installed\n" +
		"homenet-acme: renew_result: renewed host=edge.example.com not_after=2027-03-01T00:00:00Z chain_sha256=" + leaf + "," + ca + ",zz\n" +
		"homenet-acme: done\n"
	out, pat := runPanelTask(t, rn("", false), dp)
	if out.ResultCode != RenewOK || out.Renew == nil || !zeroed(pat) || dp.wrote != RemoteAcme+StageSuffix {
		t.Fatalf("%+v", out)
	}
	// S2-A: the timer path is reached only through the rename.
	if want := "server.exec|mv -f '/var/lib/homenet-deploy/acme-renew-v4.sh.new' '/var/lib/homenet-deploy/acme-renew-v4.sh' && " +
		"exec '/var/lib/homenet-deploy/acme-renew-v4.sh' renew"; dp.calls[3] != want {
		t.Fatalf("calls %v", dp.calls)
	}
	r := *out.Renew
	if !r.Renewed || r.Host != "edge.example.com" || r.NotAfter != "2027-03-01T00:00:00Z" || len(r.Chain) != 2 {
		t.Fatalf("%+v", r)
	}
	r.MatchPins(nil)
	if r.Data()["fingerprint_match"] != nil || r.Data()["fingerprint"] != leaf[:16] {
		t.Fatalf("%v", r.Data())
	}
	r.MatchPins([]string{ca})
	if r.Data()["fingerprint_match"] != true {
		t.Fatal("pinned CA in chain")
	}
	r.MatchPins([]string{ca, strings.Repeat("3c", 32)})
	if r.Data()["fingerprint_match"] != false {
		t.Fatal("stale pin")
	}
	// the deploy marker is not the renew marker; a missing result line fails
	for _, o := range []string{"homenet-deploy: done\n", "homenet-acme: done\n"} {
		dp.exec.Out = o
		if out, _ := runPanelTask(t, rn("", false), dp); out.ResultCode != DeployFailed || out.Stage != 3 {
			t.Fatalf("%q: %+v", o, out)
		}
	}
	dp.exec.Out = "homenet-acme: renew_result: bogus not_after=$(id) host=A.b\nhomenet-acme: done\n"
	out, _ = runPanelTask(t, rn("", false), dp)
	if d := out.Renew.Data(); d["last_result"] != "unknown" || d["not_after"] != nil || out.Renew.Host != "" || d["renewed"] != false {
		t.Fatalf("%v", d)
	}
}

func TestRenewVerificationEvidence(t *testing.T) {
	for _, v := range []string{"pending", "verified", "rolled_back", "unknown", "invalid"} {
		d := renewDone(renewLine + "unchanged verification=" + v + "\n").Renew.Data()
		if v == "unknown" || v == "invalid" {
			if d["verification"] != nil {
				t.Fatal("unsupported handshake evidence")
			}
		} else if d["verification"] != v {
			t.Fatal("lost handshake evidence")
		}
	}
}
