//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// v2.0.0 data refresh: one POST /configs/geo (and POST /upgrade/lgbm only on
// a Smart core with general.smart_lightgbm), the core PID unchanged, never
// an OpenClash restart, one attempt only, the outcome recorded.

type refreshCtl struct {
	calls  []string
	geo    string
	lgbm   string
	verOK  bool
	pidSeq []string
}

func (c *refreshCtl) call(method, path, _ string) string {
	c.calls = append(c.calls, method+" "+path)
	switch {
	case path == "/version":
		if c.verOK {
			return "{}\n200"
		}
		return "\n000"
	case method == "POST" && path == "/configs/geo":
		return "\n" + c.geo
	case method == "POST" && path == "/upgrade/lgbm":
		return "\n" + c.lgbm
	}
	return "\n404"
}

func refreshEngine(t *testing.T, smartLGBM bool, coreV string, c *refreshCtl) (*Engine, *sink, *v4box) {
	t.Helper()
	b := newV4Box(t)
	d := v4Doc(true)
	if smartLGBM {
		d["general"].(map[string]any)["smart_lightgbm"] = true
	}
	writeV4(t, b.etc, d, 1)
	core := filepath.Join(b.bin, "smart-core")
	writeExec(t, core, "#!/bin/sh\n[ \"$1\" = -v ] && { echo '"+coreV+"'; exit 0; }\nexit 0\n")
	writeExec(t, filepath.Join(b.bin, "uci"), "#!/bin/sh\n[ \"$3\" = openclash.config.config_path ] && { echo '"+b.liveCfg+"'; exit 0; }\n[ \"$1\" = -q ] && { echo 0; exit 0; }\nexit 0\n")
	e, s := b.engine(true)
	e.Env.CoreBin = core
	n := 0
	e.SettleSample = func(context.Context) (runtime.CoreIdentity, string) {
		pid := "4242"
		if n < len(c.pidSeq) {
			pid = c.pidSeq[n]
		}
		n++
		return runtime.CoreIdentity{PID: pid, Ticks: "1", Cfg: b.liveCfg}, ""
	}
	e.Ctl = c.call
	return e, s, b
}

func TestDataRefreshGeoOnlyWithoutLightGBM(t *testing.T) {
	c := &refreshCtl{geo: "204", lgbm: "204", verOK: true}
	e, s, b := refreshEngine(t, false, "Mihomo Meta v1.19.34 linux amd64", c)
	before := initCalls(b)
	code, st := e.DataRefresh(context.Background())
	e.Close()
	if code != ExitOK || st.Geo != RefreshOK || st.LGBM != RefreshSkipped || !st.PIDSame {
		t.Fatalf("code %d state %+v\n%s", code, st, s.text())
	}
	if got := strings.Join(c.calls, ","); got != "GET /version,POST /configs/geo" {
		t.Fatalf("controller calls %q", got)
	}
	if initCalls(b) != before {
		t.Fatal("data refresh must never run the OpenClash init script")
	}
	if rec, ok := ReadDataRefresh(b.etc); !ok || rec.Geo != RefreshOK {
		t.Fatalf("state not recorded: %+v", rec)
	}
}

func TestDataRefreshLightGBMOnlyOnSmartCore(t *testing.T) {
	for _, tc := range []struct {
		core  string
		calls string
		lgbm  string
	}{
		{"Mihomo Meta v1.19.34 linux amd64", "GET /version,POST /configs/geo", RefreshSkipped},
		{"Mihomo Meta alpha-smart-0a1b2c linux amd64", "GET /version,POST /configs/geo,POST /upgrade/lgbm", RefreshOK},
	} {
		c := &refreshCtl{geo: "204", lgbm: "204", verOK: true}
		e, s, _ := refreshEngine(t, true, tc.core, c)
		code, st := e.DataRefresh(context.Background())
		e.Close()
		if code != ExitOK || st.LGBM != tc.lgbm || strings.Join(c.calls, ",") != tc.calls {
			t.Fatalf("%s: code %d %+v calls %v\n%s", tc.core, code, st, c.calls, s.text())
		}
	}
}

func TestDataRefreshFailureKeepsFilesNoRetry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		c      *refreshCtl
		reason string
		posts  int
	}{
		{"no exit", &refreshCtl{geo: "500", verOK: true}, "download_failed", 1},
		{"controller down", &refreshCtl{geo: "204", verOK: false}, "controller_unreachable", 0},
		{"pid changed", &refreshCtl{geo: "204", verOK: true, pidSeq: []string{"4242", "5151"}}, "download_failed", 1},
	} {
		e, s, b := refreshEngine(t, false, "Mihomo Meta v1.19.34", tc.c)
		geo := filepath.Join(b.oc, "GeoSite.dat")
		os.WriteFile(geo, []byte("old"), 0o600)
		code, st := e.DataRefresh(context.Background())
		e.Close()
		posts := strings.Count(strings.Join(tc.c.calls, ","), "POST ")
		if code != ExitErr || st.Reason != tc.reason || posts != tc.posts {
			t.Fatalf("%s: code %d %+v calls %v\n%s", tc.name, code, st, tc.c.calls, s.text())
		}
		if b, _ := os.ReadFile(geo); string(b) != "old" {
			t.Fatalf("%s: data file touched", tc.name)
		}
		if rec, ok := ReadDataRefresh(b.etc); !ok || rec.Reason != tc.reason {
			t.Fatalf("%s: outcome not recorded: %+v", tc.name, rec)
		}
	}
}

func TestDataRefreshUnmanagedIsANoop(t *testing.T) {
	b := newV4Box(t)
	c := &refreshCtl{geo: "204", verOK: true}
	e, _ := b.engine(true)
	e.Ctl = c.call
	code, st := e.DataRefresh(context.Background())
	e.Close()
	if code != ExitOK || st.Reason != "unmanaged" || len(c.calls) != 0 {
		t.Fatalf("unmanaged: code %d %+v calls %v", code, st, c.calls)
	}
}
