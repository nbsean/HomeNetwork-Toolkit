//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// v1.3 B1 (Contract v3 foundation) v2 compatibility: every v1 and v2
// method, called with its v1 / v2 parameters through the real `__rpcd call`
// path, must answer exactly as v1.2.0 (dev@cb2385a, homenet 1.0.0-24) did,
// apart from the documented additive keys in v3Additive. This keeps
// luci-app-homenet 1.0.0-18 and 1.0.0-16 working unchanged.
// testdata/v2-compat.golden.json was recorded by running this same test on
// the cb2385a tree with HOMENET_V2COMPAT_RECORD=1; it is never regenerated
// on a later tree. Timestamps and the temporary root are normalised.
//
// The task_status cases freeze the v2 structured result sub-objects in the
// shape the v1.2.0 runners write them: sync warn_codes, a recovered apply's
// attribution (egress_chain, providers[name,nodes,status],
// restored_snapshot), the vps_cleanup result (mode, protocol, removed,
// export_deleted, export_nodes_left, router_nodes_left, hint), the
// vps_deploy sni_changed flag and the top-level warn_codes / attribution
// aliases.

const v2TaskID = "t-20261128T010203Z-"

// v2Records are task files in the exact v1.2.0 runner shape (final states
// only: never stale, so no /proc lookup).
var v2Records = map[string]string{
	"bbbbbbb1": `{"schema_version":1,"task_id":"%ID%","action":"sync","state":"succeeded","accepted_at":"2026-11-28T01:02:03Z","started_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:02:09Z","deadline_seconds":180,"exit_code":0,"result_code":"OK","generation_id":"g4-20261128T010209Z-0123abcd","log_tail":["[homenet] sync done"],"result":{"warn_codes":["relay_spof","sensitive_relaxed"]}}`,
	"bbbbbbb2": `{"schema_version":1,"task_id":"%ID%","action":"apply","state":"recovered","accepted_at":"2026-11-28T01:02:03Z","started_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:03:09Z","deadline_seconds":300,"exit_code":2,"result_code":"APPLY_FAILED_RESTORED","generation_id":"g4-20261128T010209Z-0123abcd","log_tail":[],"result":{"warn_codes":[],"attribution":{"egress_chain":["Proxies","✈️ S-a","HK 01"],"providers":[{"name":"sub_a","nodes":0,"status":"empty"},{"name":"sub_b","nodes":2,"status":"ok"}],"restored_snapshot":"openclash-20261128T010203Z.tar.gz"}}}`,
	"bbbbbbb3": `{"schema_version":1,"task_id":"%ID%","action":"vps_cleanup","state":"succeeded","accepted_at":"2026-11-28T01:02:03Z","started_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:02:30Z","deadline_seconds":300,"params":{"vps_id":"7","mode":"remove","protocol":"hysteria2"},"exit_code":0,"result_code":"VPS_CLEANUP_OK","log_tail":[],"result":{"export_deleted":false,"export_nodes_left":1,"mode":"remove","protocol":"hysteria2","removed":["hysteria2"],"router_nodes_left":1,"hint":"delete_router_nodes_in_luci"}}`,
	"bbbbbbb4": `{"schema_version":1,"task_id":"%ID%","action":"vps_cleanup","state":"succeeded","accepted_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:02:30Z","deadline_seconds":300,"exit_code":0,"result_code":"VPS_CLEANUP_OK","log_tail":[],"result":{"export_deleted":true,"export_nodes_left":0,"mode":"uninstall","protocol":null,"removed":["hysteria2","shared"],"router_nodes_left":0}}`,
	"bbbbbbb5": `{"schema_version":1,"task_id":"%ID%","action":"vps_deploy","state":"failed","accepted_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:04:30Z","deadline_seconds":300,"exit_code":1,"result_code":"VPS_DEPLOY_FAILED","reason":"deploy_budget","log_tail":[],"result":{"sni_changed":true}}`,
	"bbbbbbb6": `{"schema_version":1,"task_id":"%ID%","action":"probe","state":"succeeded","accepted_at":"2026-11-28T01:02:03Z","finished_at":"2026-11-28T01:02:13Z","deadline_seconds":60,"params":{"scope":"active"},"exit_code":0,"result_code":"PROBE_OK","log_tail":[]}`,
}

// v2Calls are the v1 calls plus every v2 method and v2 parameter shape
// that is answered without starting a task.
func v2Calls() [][2]string {
	pat := `"deploy_pat":"nzp_` + `V2COMPAT0000abcdefgh"`
	vr := `"protocol":"vless-reality","port":443,"sni":"www.example.com","dest":"www.example.com:443",`
	out := v1Calls()
	out = append(out, [][2]string{
		{"task_start_probe", `{"scope":"bogus"}`}, {"task_start_probe", `{"scope":"all","groups":"Proxies"}`},
		{"task_start_probe", `{"groups":"a,b,c,d,e"}`}, {"task_start_probe", `{"groups":""}`},
		{"task_start_probe", `{"groups":"a/b"}`}, {"task_start_probe", `{"scope":"active","x":"1"}`},
		{"task_start_apply", `{"generation_id":"g4-20261128T010203Z-aaaaaaaa"}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"remove","protocol":"hysteria2","confirm":"07",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"purge","confirm":"7",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"uninstall","protocol":"hysteria2","confirm":"7",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"remove","confirm":"7",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"remove","protocol":"anytls","confirm":"7",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":8,"mode":"uninstall","confirm":"8",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"uninstall","confirm":"7","sni":"",` + pat + `}`},
		{"task_start_vps_cleanup", `{"vps_id":7,"mode":"uninstall","confirm":"7","deploy_pat":"nzp_short"}`},
		{"task_start_vps_cleanup", `{}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"hysteria2","port":8443,"sni":"Bad.Example.com","dest":"","node_name":"jp2","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"hysteria2","port":8443,"sni":"cdn.example.com","dest":"x.com:443","node_name":"jp2","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"hysteria2","port":8443,"sni":"cert.example.com","dest":"","node_name":"jp2","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"hysteria2","port":80,"sni":"","dest":"","node_name":"jp2","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,` + vr + `"node_name":"jp 1","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,` + vr + `"node_name":"jp1","region":"XX",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"vless-reality","port":443,"sni":"www.example.com","dest":"www.example.com","node_name":"jp1","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"vless-ws-tls","port":443,"sni":"www.example.com","dest":"www.example.com:443","node_name":"jp1","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,` + vr + `"node_name":"jp1","region":"JP","auto_import":"yes",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,` + vr + `"node_name":"jp1","region":"JP","mode":"remove",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":0,` + vr + `"node_name":"jp1","region":"JP",` + pat + `}`},
		{"task_start_vps_deploy", `{"vps_id":7,` + vr + `"node_name":"jp1","region":"JP","deploy_pat":"nzp_short"}`},
	}...)
	for _, id := range []string{"bbbbbbb1", "bbbbbbb2", "bbbbbbb3", "bbbbbbb4", "bbbbbbb5", "bbbbbbb6"} {
		out = append(out, [2]string{"task_status", `{"task_id":"` + v2TaskID + id + `"}`})
	}
	return out
}

func writeV2Records(t *testing.T, run string) {
	t.Helper()
	dir := filepath.Join(run, "tasks")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chmod(run, 0o700)
	for id, rec := range v2Records {
		full := v2TaskID + id
		body := strings.Replace(rec, "%ID%", full, 1) + "\n"
		if err := os.WriteFile(filepath.Join(dir, full+".json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// b2Transitions (v1.3 B2, T-C): the one recorded call whose answer B2
// changes on purpose. v2 refused "vless-ws-tls" as the reserved, unknown
// protocol (E_VALIDATION path protocol); B2 registers it with its own
// closed key set {host, path, transport}, so the recorded request (which
// carries sni / dest, not its keys) is now E_INVALID_PARAM. Both answers
// are rejections before any task starts; LuCI 1.0.0-18 never sends this
// protocol. {recorded v2 answer, B2 answer}.
var b2Transitions = map[string][2]string{
	"152 task_start_vps_deploy": {
		`{"body":{"code":"E_VALIDATION","error":"E_VALIDATION","errors":[{"code":"pattern","path":"protocol"}],"method":"task_start_vps_deploy","ok":false,"schema_version":1},"rc":0}`,
		`{"body":{"detail":"invalid parameters","error":"E_INVALID_PARAM","method":"task_start_vps_deploy","ok":false,"schema_version":1},"rc":0}`},
}

// v3Additive are the only top-level keys a later contract may add to a v2
// reply (B1: contract_max and capabilities on status / intent_get).
var v3Additive = map[string]bool{"contract_max": true, "capabilities": true, "envelope": true} // v1.4 A1: + envelope

// v3CapsAdditive are the only keys B1 adds inside an existing
// capabilities object (intent_get): the Contract v3 feature map (B3: +
// ca_fingerprint_protocols).
var v3CapsAdditive = []string{"acme", "ca_fingerprint", "ca_fingerprint_protocols", "envelope_v3", "network_preset", "probe_scope", "smart_toggle", "adopt", "rule_sets", "vps_cleanup", "vps_protocols", "web_config"} // v1.5.0 PR A: + smart_toggle; PR L: + web_config

// enumsAdditive are the only values a later contract appends to an existing
// enums list (v1.3 B2: node_protocols += vless-ws-tls). They are stripped
// only when the recorded list is exactly the prefix before them, so a
// reordered or removed value still fails.
var enumsAdditive = map[string][]string{"node_protocols": {"vless-ws-tls", "vmess"}, // v1.6.0 PR V: + vmess
	// v1.6.0 PR C: custom rule sets + business-group targets (appended)
	"rule_types": {"RULE-SET"}, "rule_targets": {"DIRECT_FIRST", "CHINA", "AI", "HQ_IP", "STREAM", "NETFLIX", "YOUTUBE"}}

// enumsKeysAdditive are enums keys a later contract adds (v1.6.0 PR C).
var enumsKeysAdditive = []string{"rule_set_behaviors", "rule_set_formats"}

// listAdditive are the only methods a later tree adds to the v2 `list`
// (v1.3 B3b: task_start_acme_renew, admin). The golden stays as recorded;
// the added method and its exact signature are pinned here.
var listAdditive = map[string]string{"task_start_acme_renew": `{"deploy_pat":"string","force":true,"host":"string","vps_id":0}`,
	"web_config": `{}`, "web_config_set": `{"enabled":true,"port":0}`, // v1.5.0 PR L
	"adopt_preview":    `{}`,                                                     // v1.6.0 PR C
	"task_start_adopt": `{"confirm":"string"}`, "task_start_adopt_restore": `{}`} // v1.6.0 PR D

// stripAdditive removes from a reply body the documented additive keys the
// recorded body does not carry, top-level and inside capabilities, and the
// documented appended enums values.
func stripAdditive(gb, wb map[string]any, top map[string]bool) {
	ge, _ := gb["enums"].(map[string]any)
	we, _ := wb["enums"].(map[string]any)
	for _, k := range enumsKeysAdditive {
		if _, old := we[k]; !old && ge != nil {
			delete(ge, k)
		}
	}
	for k, add := range enumsAdditive {
		g, _ := ge[k].([]any)
		w, _ := we[k].([]any)
		if w == nil || len(g) != len(w)+len(add) {
			continue
		}
		tail := true
		for i, a := range add {
			tail = tail && g[len(w)+i] == a
		}
		if tail {
			ge[k] = g[:len(w)]
		}
	}
	gc, _ := gb["capabilities"].(map[string]any)
	wc, _ := wb["capabilities"].(map[string]any)
	if gc != nil && wc != nil {
		for _, a := range v3CapsAdditive {
			if _, old := wc[a]; !old {
				delete(gc, a)
			}
		}
	}
	for a := range top {
		if _, old := wb[a]; !old {
			delete(gb, a)
		}
	}
}

func TestV2CompatAgainstV2Golden(t *testing.T) {
	b := nzBox(t)
	b.env = append(b.env, "HOMENET_ENVCHECK_CACHE="+filepath.Join(b.root, "envcache", "env.json"))
	writeV2Records(t, b.run)
	golden := filepath.Join("testdata", "v2-compat.golden.json")
	got := map[string]any{}
	for i, c := range v2Calls() {
		_, raw, rc := b.call(c[0], c[1])
		got[strconv.Itoa(100+i)+" "+c[0]] = map[string]any{"rc": rc, "body": v1Normalise(raw, b.root)}
	}
	out, _ := exec0list(t, b)
	got["list"] = v1Normalise(out, b.root)
	if os.Getenv("HOMENET_V2COMPAT_RECORD") == "1" {
		j, _ := json.MarshalIndent(got, "", " ")
		if err := os.WriteFile(golden, append(j, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(golden)
	var want map[string]any
	if err != nil || json.Unmarshal(raw, &want) != nil || len(want) != len(got) {
		t.Fatalf("golden unreadable or call set changed (%d vs %d)", len(want), len(got))
	}
	for k, w := range want {
		g := got[k]
		if k == "list" {
			listCompatible(t, g, w)
			continue
		}
		gb, _ := g.(map[string]any)["body"].(map[string]any)
		wb, _ := w.(map[string]any)["body"].(map[string]any)
		stripAdditive(gb, wb, v3Additive)
		gj, _ := json.Marshal(g)
		wj, _ := json.Marshal(w)
		if b2, ok := b2Transitions[k]; ok {
			// recorded answer kept byte-identical in the golden; the B2
			// answer is pinned here instead
			if string(gj) != b2[1] || string(wj) != b2[0] {
				t.Fatalf("%s (B2 transition):\n now %s\n v2  %s", k, gj, wj)
			}
			continue
		}
		if string(gj) != string(wj) {
			t.Fatalf("%s differs from v2:\n now %s\n v2  %s", k, gj, wj)
		}
	}
}

// listCompatible: every recorded method and parameter keeps its type; a
// later tree may only add methods or optional parameters.
func listCompatible(t *testing.T, g, w any) {
	t.Helper()
	gm, wm := g.(map[string]any), w.(map[string]any)
	for m, sig := range wm {
		gs, _ := gm[m].(map[string]any)
		for p, typ := range sig.(map[string]any) {
			gj, _ := json.Marshal(gs[p])
			wj, _ := json.Marshal(typ)
			if gs == nil || string(gj) != string(wj) {
				t.Fatalf("list: method %s param %s changed", m, p)
			}
		}
	}
	for m, sig := range gm {
		if _, recorded := wm[m]; recorded {
			continue
		}
		if gj, _ := json.Marshal(sig); listAdditive[m] != string(gj) {
			t.Fatalf("list: unexpected added method %s %s", m, gj)
		}
	}
}
