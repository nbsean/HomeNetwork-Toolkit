//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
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
	if code == ExitOK || st.PIDSame {
		t.Fatalf("pid change not reported: %+v", st)
	}
}
