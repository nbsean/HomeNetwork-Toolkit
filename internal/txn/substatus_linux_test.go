//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// v2.1.3 manual subscription update: one PUT /providers/proxies/sub_<id>
// through the controller, never a restart, the core PID unchanged, one
// attempt; an unknown id or a bad id never reaches the controller.

type subCtl struct {
	calls []string
	put   string
	nodes int
}

func (c *subCtl) call(method, path, _ string) string {
	c.calls = append(c.calls, method+" "+path)
	switch {
	case path == "/version":
		return "{}\n200"
	case method == "GET" && path == "/providers/proxies":
		ps := make([]string, c.nodes)
		for i := range ps {
			ps[i] = `{"name":"x","alive":true}`
		}
		return `{"providers":{"sub_s1":{"updatedAt":"2026-12-06T14:02:15Z","proxies":[` + strings.Join(ps, ",") + `]}}}` + "\n200"
	case method == "PUT" && path == "/providers/proxies/sub_s1":
		if c.put == "200" || c.put == "204" { // a failed fetch keeps the current nodes
			c.nodes = 90
		}
		return "\n" + c.put
	}
	return "\n404"
}

func subEngine(t *testing.T, c *subCtl, pids []string) (*Engine, *sink) {
	t.Helper()
	b := newV4Box(t)
	writeV4(t, b.etc, v4Doc(true), 1)
	writeExec(t, filepath.Join(b.bin, "uci"), "#!/bin/sh\n[ \"$3\" = openclash.config.config_path ] && { echo '"+b.liveCfg+"'; exit 0; }\nexit 0\n")
	e, s := b.engine(true)
	n := 0
	e.SettleSample = func(context.Context) (runtime.CoreIdentity, string) {
		pid := "4242"
		if n < len(pids) {
			pid = pids[n]
		}
		n++
		return runtime.CoreIdentity{PID: pid, Ticks: "1", Cfg: b.liveCfg}, ""
	}
	e.Ctl = c.call
	return e, s
}

func TestSubUpdateOK(t *testing.T) {
	c := &subCtl{put: "204", nodes: 12}
	e, _ := subEngine(t, c, nil)
	code, st := e.SubUpdate(context.Background(), "s1")
	if code != ExitOK || st.Result != RefreshOK || !st.PIDSame || st.After == nil || st.After.Nodes != 90 || !st.Compared || st.Added != 78 || st.Removed != 0 {
		t.Fatalf("code=%d st=%+v", code, st)
	}
	puts := 0
	for _, l := range c.calls {
		if strings.HasPrefix(l, "PUT ") {
			puts++
		}
		if strings.Contains(l, "/restart") || strings.Contains(l, "/configs") {
			t.Fatalf("unexpected call %q", l)
		}
	}
	if puts != 1 {
		t.Fatalf("PUT calls %d: %v", puts, c.calls)
	}
}

func TestSubUpdateFailedKeepsNodesNoRetry(t *testing.T) {
	c := &subCtl{put: "503", nodes: 12}
	e, _ := subEngine(t, c, nil)
	code, st := e.SubUpdate(context.Background(), "s1")
	if code == ExitOK || st.Result != RefreshFailed || st.Reason != "download_failed" || st.After == nil || st.After.Nodes != 12 {
		t.Fatalf("code=%d st=%+v", code, st)
	}
	if n := strings.Count(strings.Join(c.calls, "|"), "PUT "); n != 1 {
		t.Fatalf("retried: %v", c.calls)
	}
}

func TestSubUpdateUnknownAndInvalidNeverPut(t *testing.T) {
	for _, sub := range []string{"nosuch", "Bad-ID", "../x", ""} {
		c := &subCtl{put: "204", nodes: 3}
		e, _ := subEngine(t, c, nil)
		code, st := e.SubUpdate(context.Background(), sub)
		if code == ExitOK || st.Result == RefreshOK {
			t.Fatalf("%q accepted: %+v", sub, st)
		}
		for _, l := range c.calls {
			if strings.HasPrefix(l, "PUT ") {
				t.Fatalf("%q reached the controller: %v", sub, c.calls)
			}
		}
	}
}

func TestSubUpdatePIDChangeIsFailure(t *testing.T) {
	c := &subCtl{put: "204", nodes: 3}
	e, _ := subEngine(t, c, []string{"4242", "5555"})
	code, st := e.SubUpdate(context.Background(), "s1")
	if code == ExitOK || st.PIDSame || st.Result == RefreshOK {
		t.Fatalf("pid change not reported: %+v", st)
	}
}

func TestAcceptedSubscriptionNeedsReadback(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"missing", "unverified"}, {"timeout", "unverified"}, {"empty", "empty"},
		{"null", "unverified"}, {"mixed", "unverified"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			c := &subCtl{put: "204", nodes: 1}
			e, _ := subEngine(t, c, nil)
			puts := 0
			e.Ctl = func(method, path, data string) string {
				if method == "PUT" {
					puts++
					return "\n204"
				}
				if path == "/providers/proxies" {
					if puts == 0 {
						return strings.Replace(c.call(method, path, data), `"name":"x"`, `"name":""`, 1)
					}
					switch tc.mode {
					case "missing":
						return "{\"providers\":{}}\n200"
					case "timeout":
						return "\n000"
					case "null":
						return `{"providers":{"sub_s1":{"proxies":[null]}}}` + "\n200"
					case "mixed":
						return `{"providers":{"sub_s1":{"proxies":[{"name":"x"},{"alive":true}]}}}` + "\n200"
					}
					c.nodes = 0
				}
				return c.call(method, path, data)
			}
			code, st := e.SubUpdate(context.Background(), "s1")
			if code == ExitOK || st.Result == RefreshOK || st.Diagnostic != tc.want || st.Retained || st.Compared || puts != 1 ||
				tc.want == "unverified" && (st.Reason != "readback_failed" || st.After != nil) {
				t.Fatalf("code=%d result=%+v PUTs=%d", code, st, puts)
			}
		})
	}
}

func TestRefreshRepairsUnknownMembersOnLegacyCore(t *testing.T) {
	c := &subCtl{put: "204", nodes: 1}
	e, _ := subEngine(t, c, nil)
	puts := 0
	e.Ctl = func(method, path, data string) string {
		if method == "PUT" {
			puts++
			return "\n204"
		}
		if path == "/providers/proxies" {
			if puts == 0 {
				return `{"providers":{"sub_s1":{"proxies":[{}]}}}` + "\n200"
			}
			return `{"providers":{"sub_s1":{"proxies":[{"name":"legacy"}]}}}` + "\n200"
		}
		return c.call(method, path, data)
	}
	code, st := e.SubUpdate(context.Background(), "s1")
	if code != ExitOK || st.Result != RefreshOK || st.After == nil || st.After.Nodes != 1 || st.After.Unknown != 1 ||
		st.Compared || st.Retained || puts != 1 {
		t.Fatalf("code=%d result=%+v PUTs=%d", code, st, puts)
	}
}

func TestSubDiagnosticEvidence(t *testing.T) {
	for _, tc := range []struct {
		message, code, want string
	}{
		{"download: unexpected status code: 404 Not Found", "500", "404"},
		{"HTTP 403 forbidden", "500", "403"},
		{"not found", "404", "controller_404"},
		{"", "403", "controller_403"},
		{"context deadline exceeded", "500", "timeout"},
		{"yaml: unmarshal errors", "400", "format"},
		{"no proxies found", "400", "empty"},
		{"https://example.invalid/404?secret=403", "500", "unknown"},
		{"Get https://timeout.example.invalid/no?yaml:404", "500", "unknown"},
		{"Get https://example.invalid/: context deadline exceeded", "500", "timeout"},
		{"file doesn't have any proxy", "500", "empty"},
		{"status code: 4049", "500", "unknown"},
		{strings.Repeat("a", 4097) + "http 403", "500", "unknown"},
		{"", "000", "controller"},
	} {
		body, _ := json.Marshal(map[string]string{"message": tc.message})
		if got := subDiagnostic(string(body)+"\n"+tc.code, tc.code, false); got != tc.want {
			t.Fatalf("want %s, got %s", tc.want, got)
		}
	}
	if subDiagnostic("", "", true) != "timeout" {
		t.Fatal("transport timeout lost")
	}
}

func TestSubUpdateRetained(t *testing.T) {
	for _, mode := range []string{"same", "members", "restart", "missing", "empty"} {
		c := &subCtl{put: "500", nodes: 3}
		var pids []string
		if mode == "restart" {
			pids = []string{"4242", "5151"}
		}
		e, _ := subEngine(t, c, pids)
		puts := 0
		e.Ctl = func(method, path, data string) string {
			if method == "PUT" {
				puts++
				if mode == "empty" {
					c.nodes = 0
					return "\n204"
				}
				return "{\"message\":\"https://example.invalid/PRIVATE status code: 404\"}\n500"
			}
			s := c.call(method, path, data)
			if puts > 0 && mode == "members" {
				return strings.ReplaceAll(s, `"name":"x"`, `"name":"other"`)
			}
			if puts > 0 && mode == "missing" {
				return "\n500"
			}
			return s
		}
		code, st := e.SubUpdate(context.Background(), "s1")
		if code == ExitOK || puts != 1 || st.Retained != (mode == "same") ||
			mode == "empty" && st.Diagnostic != "empty" || mode != "empty" && st.Diagnostic != "404" {
			t.Fatalf("%s: %d %d %+v", mode, code, puts, st)
		}
	}
}
