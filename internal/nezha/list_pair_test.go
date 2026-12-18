// SPDX-License-Identifier: GPL-3.0-or-later
package nezha

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestListPairCache(t *testing.T) {
	panel := goodPanel(t)
	var mu sync.Mutex
	call := func(ctx context.Context, url, tok string, body []byte) (platform.RPCReply, error) {
		var req pairTestRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return platform.RPCReply{}, err
		}
		if req.Params.Args.Path == StatusPath {
			return pairTestFile(req.ID, goodStatus, ""), nil
		}
		mu.Lock()
		defer mu.Unlock()
		return panel.call(ctx, url, tok, body)
	}
	verifyListCache(t, PullSpec{URL: testURL, Token: testTok, Whitelist: []int{7}, Call: call, listTarget: 7})
}

func TestListSingleTarget(t *testing.T) {
	dir := t.TempDir()
	panel := goodPanel(t)
	initial := pull(t, dir, panel, 7, 8)
	old, _ := initial.State.Find(8)
	before, err := os.Stat(ExportFile(dir, 7))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	reads := 0
	ids := map[int]bool{}
	call := func(ctx context.Context, url, tok string, body []byte) (platform.RPCReply, error) {
		mu.Lock()
		defer mu.Unlock()
		var req pairTestRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return platform.RPCReply{}, err
		}
		if req.Params.Name == "fs.read" {
			reads++
			if ids[req.ID] {
				t.Errorf("duplicate read ID %d", req.ID)
			}
			ids[req.ID] = true
			limit := MaxExportBytes
			if req.Params.Args.Path == StatusPath {
				limit = maxStatusBytes
			}
			if req.Params.Args.Length != limit+1 || req.Params.Args.Encoding != "utf8" {
				t.Error("incorrect read length or encoding")
			}
			if !bytes.Contains(body, []byte(`"server_id":7`)) {
				t.Error("read unrelated VPS")
			}
			if req.Params.Args.Path == StatusPath {
				return pairTestFile(req.ID, goodStatus, ""), nil
			}
		}
		return panel.call(ctx, url, tok, body)
	}
	result := Pull(context.Background(), PullSpec{Etc: dir, URL: testURL, Token: testTok, Whitelist: []int{7, 8}, Call: call, listTarget: 7})
	other, _ := result.State.Find(8)
	if result.ResultCode != ResultOK || reads != 2 || other.ExportFresh || other.Export == nil || other.LastOKAt != old.LastOKAt {
		t.Fatal("incorrect scope or freshness")
	}
	after, err := os.Stat(ExportFile(dir, 7))
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("unchanged export rewritten")
	}
}

func TestOtherVPSInventoryOnly(t *testing.T) {
	dir, panel := t.TempDir(), goodPanel(t)
	seed := pull(t, dir, panel, 7, 8).State
	old, _ := seed.Find(8)
	if old.Export == nil {
		t.Fatal("missing baseline export")
	}
	for i := range seed.VPS {
		if seed.VPS[i].VPSID == 8 {
			seed.VPS[i].Nodes = &NodesStatus{Version: 2, GeneratedAt: "old"}
			seed.VPS[i].LastPullAt, seed.VPS[i].LastOKAt = "last-read", "last-verified"
		}
	}
	if err := saveState(dir, seed); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"offline", "online", "denied", "hidden", "online"} {
		panel = goodPanel(t)
		want := StatusOnline
		switch phase {
		case "offline":
			panel.servers[1]["online"] = false
			want = StatusOffline
		case "denied":
			panel.fail = map[string]func(int) platform.RPCReply{"server.list": toolErr}
			want = StatusUnknown
		case "hidden":
			panel.servers = panel.servers[:1]
			want = StatusUnknown
		}
		var mu sync.Mutex
		reads := 0
		call := func(ctx context.Context, url, tok string, body []byte) (platform.RPCReply, error) {
			mu.Lock()
			defer mu.Unlock()
			var req pairTestRequest
			if err := json.Unmarshal(body, &req); err != nil {
				return platform.RPCReply{}, err
			}
			if req.Params.Name == "fs.read" {
				reads++
				if !bytes.Contains(body, []byte(`"server_id":7`)) {
					t.Error("non-target VPS read")
				}
				if req.Params.Args.Path == StatusPath {
					return pairTestFile(req.ID, goodStatus, ""), nil
				}
			}
			return panel.call(ctx, url, tok, body)
		}
		Pull(context.Background(), PullSpec{Etc: dir, URL: testURL, Token: testTok, Whitelist: []int{7, 8}, Call: call, listTarget: 7})
		got, err := LoadState(dir)
		v, ok := got.Find(8)
		if err != nil || !ok || v.Status != want || (want != StatusUnknown && v.Reason != "") ||
			v.ExportFresh || v.LastPullAt != "last-read" || v.LastOKAt != "last-verified" ||
			v.Export == nil || v.Export.Digest != old.Export.Digest || v.Nodes == nil || v.Nodes.GeneratedAt != "old" {
			t.Fatalf("%s: inventory or cache inconsistent", phase)
		}
		if phase == "denied" && reads != 0 || phase != "denied" && reads != 2 {
			t.Fatalf("%s: unexpected reads %d", phase, reads)
		}
	}
}

type pairTestRequest struct {
	ID     int
	Params struct {
		Name string
		Args struct {
			Path, Encoding string
			Length         int
		} `json:"arguments"`
	}
}

func pairTestFile(id int, data, sum string) platform.RPCReply {
	return rpcOK(id, map[string]any{"content": data, "encoding": "utf8", "size": len(data), "sha256": sum})
}
func verifyListCache(t *testing.T, s PullSpec) {
	ctx := context.Background()
	s.Etc = t.TempDir()
	id := s.listTarget
	baseline := Pull(ctx, s)
	v, ok := baseline.State.Find(id)
	if !ok || !v.ExportFresh || v.Nodes == nil {
		t.Fatal("valid pair not cached")
	}
	file := ExportFile(s.Etc, id)
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("missing baseline")
	}
	for _, fault := range []string{"permission", "inventory_denied", "offline", "unlisted", "export_hash", "status_hash", "status_schema", "export_schema", "status_denied", "missing_export_and_invalid_status"} {
		t.Run(fault, func(t *testing.T) {
			test := s
			test.Call = func(ctx context.Context, url, tok string, body []byte) (platform.RPCReply, error) {
				var req pairTestRequest
				if err := json.Unmarshal(body, &req); err != nil {
					return platform.RPCReply{}, err
				}
				name, path := req.Params.Name, req.Params.Args.Path
				if name == "meta.whoami" && fault == "permission" {
					return toolErr(req.ID), nil
				}
				if name == "server.list" && fault == "inventory_denied" {
					return toolErr(req.ID), nil
				}
				if name == "server.list" && (fault == "offline" || fault == "unlisted") {
					servers := []map[string]any{}
					if fault == "offline" {
						servers = append(servers, map[string]any{"id": id, "online": false})
					}
					return rpcOK(req.ID, map[string]any{"servers": servers}), nil
				}
				if name == "fs.read" {
					if fault == "permission" || fault == "inventory_denied" || fault == "offline" || fault == "unlisted" {
						t.Error("read after failed access gate")
						return toolErr(req.ID), nil
					}
					if path == StatusPath {
						switch fault {
						case "status_denied", "missing_export_and_invalid_status":
							return toolErr(req.ID), nil
						case "status_hash":
							return pairTestFile(req.ID, goodStatus, "incorrect"), nil
						case "status_schema":
							return pairTestFile(req.ID, "{}", ""), nil
						}
					}
					if path == ExportPath {
						switch fault {
						case "export_hash":
							return pairTestFile(req.ID, "{}", "incorrect"), nil
						case "export_schema":
							return pairTestFile(req.ID, "{}", ""), nil
						case "missing_export_and_invalid_status":
							return notFound(req.ID), nil
						}
					}
				}
				return s.Call(ctx, url, tok, body)
			}
			got := Pull(ctx, test)
			v2, ok := got.State.Find(id)
			if !ok || v2.ExportFresh || v2.LastOKAt != v.LastOKAt {
				t.Fatal("invalid freshness after failure")
			}
			disk, err := os.ReadFile(file)
			if err != nil || !bytes.Equal(disk, want) {
				t.Fatal("last valid bytes changed")
			}
			if _, reason, err := ReadExport(s.Etc, id); err != nil || reason != "" {
				t.Fatal("old export unreadable")
			}
		})
	}
	if recovered := Pull(ctx, s); recovered.ResultCode != ResultOK {
		t.Fatal("did not recover on a valid pair")
	}
}

func TestExportPublicationBoundary(t *testing.T) {
	dir := seedLKG(t)
	st, err := LoadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := st.Find(7)
	if !ok || v.Export == nil {
		t.Fatal("missing seed")
	}
	b, err := os.ReadFile(ExportFile(dir, 7))
	if err != nil {
		t.Fatal(err)
	}
	next := *v.Export
	next.Slot = 1 + next.Slot%2
	if err := writeExport(dir, 7, &next, []byte("interrupted")); err != nil {
		t.Fatal(err)
	}
	if _, r, e := ReadExport(dir, 7); r != "" || e != nil {
		t.Fatal("lost committed cache")
	}
	if err := writeExport(dir, 7, &next, b); err != nil {
		t.Fatal(err)
	}
	next.Digest = "wrong"
	for i := range st.VPS {
		if st.VPS[i].VPSID == 7 {
			st.VPS[i].Export = &next
		}
	}
	if err := saveState(dir, st); err != nil {
		t.Fatal(err)
	}
	if _, r, e := ReadExport(dir, 7); r == "" && e == nil {
		t.Fatal("mixed generations accepted")
	}
}
func TestRemotePairMismatch(t *testing.T) {
	dir := seedLKG(t)
	panel := goodPanel(t)
	old := ExportFile(dir, 7)
	call := func(ctx context.Context, url, tok string, body []byte) (platform.RPCReply, error) {
		var q pairTestRequest
		if err := json.Unmarshal(body, &q); err != nil {
			return platform.RPCReply{}, err
		}
		if q.Params.Args.Path == StatusPath {
			return pairTestFile(q.ID, `{"export_sha256":"empty",`+goodStatus[1:], ""), nil
		}
		return panel.call(ctx, url, tok, body)
	}
	o := Pull(context.Background(), PullSpec{Etc: dir, URL: testURL, Token: testTok, Whitelist: []int{7}, Call: call, listTarget: 7})
	v, _ := o.State.Find(7)
	if v.Reason != "cache_mismatch" || v.ExportFresh || v.Export == nil || old != ExportFile(dir, 7) {
		t.Fatalf("unexpected cache state %s", v.Reason)
	}
}

func TestNodeChangeOnlyReadsAffectedServer(t *testing.T) {
	for _, action := range []string{"add", "edit", "remove", "restore", "upgrade"} {
		t.Run(action, func(t *testing.T) {
			dir, panel := t.TempDir(), goodPanel(t)
			initial := pull(t, dir, panel, 7, 8)
			other, _ := initial.State.Find(8)
			before, _ := initial.State.Find(7)
			var mu sync.Mutex
			count := map[string]int{}
			call := func(ctx context.Context, url, tok string, body []byte) (platform.RPCReply, error) {
				mu.Lock()
				defer mu.Unlock()
				var req pairTestRequest
				if err := json.Unmarshal(body, &req); err != nil {
					t.Error(err)
					return platform.RPCReply{}, err
				}
				count[req.Params.Name]++
				if req.Params.Name == "fs.read" {
					if !bytes.Contains(body, []byte(`"server_id":7`)) {
						t.Error("unrelated export read")
					}
					if action == "remove" {
						if req.Params.Args.Path == ExportPath {
							return notFound(req.ID), nil
						}
						return pairTestFile(req.ID, `{"export_sha256":"empty",`+goodStatus[1:], ""), nil
					}
					if req.Params.Args.Path == StatusPath {
						if action == "upgrade" {
							status := `{"export_sha256":"` + before.Export.Digest + `",` + strings.Replace(goodStatus[1:], `"r1"`, `"jp1"`, 1)
							return pairTestFile(req.ID, status, ""), nil
						}
						return pairTestFile(req.ID, goodStatus, ""), nil
					}
				}
				return panel.call(ctx, url, tok, body)
			}
			s := DeploySpec{Req: nr(action, "name", "a1"), Pull: PullSpec{Etc: dir, URL: testURL, Token: testTok, Whitelist: []int{7, 8}, Call: call}}
			d := &deployer{}
			if action == "upgrade" {
				d.out = "homenet-nodes: node jp1 upgraded 26.11.9\nhomenet-nodes: upgrade_summary upgraded=1 rolled_back=0 failed=0\n"
			}
			result := s.nodesFinish(context.Background(), d)
			after, err := LoadState(dir)
			if err != nil || result.Data["router_synced"] != true || count["fs.read"] != 2 || count["meta.whoami"] != 1 || count["server.list"] != 1 {
				t.Fatal("missing check or unexpected result", count, err)
			}
			v, _ := after.Find(7)
			u, _ := after.Find(8)
			if u.ExportFresh || u.LastOKAt != other.LastOKAt || u.LastPullAt != other.LastPullAt || u.Export == nil || !v.ExportFresh || (v.Export == nil) != (action == "remove") {
				t.Fatal("cache freshness or deletion mismatch")
			}
			if action == "upgrade" {
				checks := result.Data["upgrade_checks"].([]map[string]string)
				if len(checks) != 1 || checks[0]["name"] != "jp1" || checks[0]["process"] != "running" {
					t.Fatal("upgrade did not use the paired status")
				}
			} else if _, exists := result.Data["upgrade_checks"]; exists {
				t.Fatal("unexpected upgrade verification")
			}
		})
	}
}
