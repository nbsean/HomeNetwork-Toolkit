// SPDX-License-Identifier: GPL-3.0-or-later

package runtime

import (
	"context"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

func TestActiveGroupSmartSelection(t *testing.T) {
	const virtual = `{"type":"Smart","now":"Smart dynamic","all":["private-node","b"]}`
	for _, tc := range []struct {
		name, body, target string
	}{
		{"virtual", virtual, "Proxies"},
		{"one member still probes group", `{"type":"smart","all":["private-node"],"now":"Smart routing"}`, "Proxies"},
		{"real", `{"type":"Smart","all":["private-node","b"],"now":"private-node"}`, "private-node"},
		{"marker also in member list", `{"type":"Smart","all":["Smart dynamic","b"],"now":"Smart dynamic"}`, "Smart dynamic"},
		{"fixed real", `{"type":"Smart","all":["private-node","b"],"now":"private-node","fixed":"private-node"}`, "private-node"},
		{"virtual pinned", `{"type":"Smart","all":["private-node"],"now":"Smart dynamic","fixed":"private-node"}`, ""},
		{"conflicting pin", `{"type":"Fallback","all":["a","b"],"now":"a","fixed":"b"}`, ""},
		{"reject", `{"type":"Smart","all":["REJECT","private-node"],"now":"REJECT"}`, ""},
		{"unknown", `{"type":"Smart","all":["private-node"],"now":"unknown"}`, ""},
		{"other type", `{"type":"Selector","all":["private-node"],"now":"Smart dynamic"}`, ""},
		{"missing selection", `{"type":"Smart","all":["private-node"],"now":""}`, ""},
		{"empty members", `{"type":"Smart","all":[],"now":"Smart dynamic"}`, ""},
		{"wrong group", `{"name":"other","type":"Smart","all":["a"],"now":"Smart dynamic"}`, ""},
		{"malformed", virtual + " {}", ""},
		{"ordinary", `{"type":"Fallback","all":["private-node","b"],"now":"private-node"}`, "private-node"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProbeFixture(t, loopbackCfg)
			f.env.Groups = []string{"Proxies", "Proxies", "optional"}
			f.env.NodeRetries = "3"
			f.run.h["curl"] = func(args []string, stdin string) (string, int) {
				u := lastURL(args)
				if strings.HasSuffix(u, "/proxies/Proxies") {
					return tc.body + "\n200", 0
				}
				if strings.HasSuffix(u, "/proxies/optional") {
					return "{}\n404", 0
				}
				return healthyCurl(args, stdin)
			}
			_, ok := f.env.ProbeOnce(context.Background(), "")
			if ok != (tc.target != "") {
				t.Fatalf("result %t, expected target %q", ok, tc.target)
			}
			checkActiveProbeCalls(t, f, tc.target)
		})
	}
}

func checkActiveProbeCalls(t *testing.T, f *probeFixture, target string) {
	t.Helper()
	delay, reads := 0, 0
	for _, c := range f.run.calls {
		if len(c.args) == 0 {
			continue
		}
		u := lastURL(c.args)
		if strings.Contains(u, "/group/") {
			t.Fatal("group-wide probe")
		}
		if strings.Contains(u, "/proxies/") {
			switch {
			case strings.Contains(u, "/delay?"):
				delay++
				path := "/proxies/" + policy.URLQuote(target) + "/delay?url=" + policy.URLQuote(f.env.ProbeURL) + "&timeout=5000&expected=204"
				if !strings.HasSuffix(u, path) || !strings.Contains(c.stdin, "Bearer "+probeSecret) {
					t.Fatal("wrong delay endpoint, parameters or missing authorization")
				}
			case strings.HasSuffix(u, "/proxies/Proxies"):
				reads++
			case strings.HasSuffix(u, "/proxies/optional"):
			default:
				t.Fatal("unexpected proxy lookup")
			}
		}
	}
	if reads != 1 || target == "" && delay != 0 || target != "" && delay != 1 {
		t.Fatalf("reads %d; delay probes %d", reads, delay)
	}
	for _, line := range f.sink.lines {
		if strings.Contains(line, "private-node") || strings.Contains(line, "Smart dynamic") || strings.Contains(line, probeSecret) {
			t.Fatal("private data in diagnostic logs")
		}
	}
}

func TestActiveGroupSmartRejectUnverifiedDelay(t *testing.T) {
	for _, tc := range []struct {
		body string
		rc   int
	}{
		{"{}\n200", 0}, {"{\"delay\":true}\n200", 0}, {"{\"delay\":0}\n200", 0},
		{"{\"delay\":34}\n200", 28}, {"{\"delay\":34}\n403", 0}, {"private-node", 7},
	} {
		f := newProbeFixture(t, loopbackCfg)
		f.env.Groups = []string{"Proxies"}
		f.run.h["curl"] = func(args []string, stdin string) (string, int) {
			u := lastURL(args)
			if strings.HasSuffix(u, "/proxies/Proxies") {
				return `{"name":"Proxies","type":"Smart","now":"Smart dynamic","all":["private-node"]}` + "\n200", 0
			}
			if strings.Contains(u, "/delay?") {
				return tc.body, tc.rc
			}
			return healthyCurl(args, stdin)
		}
		if _, ok := f.env.ProbeOnce(context.Background(), ""); ok {
			t.Fatal("unverified delay accepted")
		}
		checkActiveProbeCalls(t, f, "Proxies")
	}
}
