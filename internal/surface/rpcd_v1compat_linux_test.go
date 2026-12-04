//go:build linux

package surface

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// B4 (Contract v2) v1 compatibility: every v1 method, called with v1
// parameters through the real `__rpcd call` path, must answer exactly as
// v1 (dev@4924468) did, except for the additive Contract v2 keys below.
// testdata/v1-compat.golden.json was recorded by running this same test
// on the v1 tree with HOMENET_V1COMPAT_RECORD=1; it is never regenerated
// on a v2 tree. Timestamps and the temporary root are normalised.

// v2Additive are the only top-level keys v2 may add to a v1 reply, plus
// the v1.3 B1 Contract v3 keys (contract_max, status.capabilities; the
// intent_get capabilities sub-keys are v3CapsAdditive) and the v1.4 S1 P3
// §20 envelope ({ok, code, data|detail_code, path}).
var v2Additive = map[string]bool{"contract": true, "result": true, "warn_codes": true, "attribution": true,
	"contract_max": true, "capabilities": true, "envelope": true}

var (
	reStamp = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ`)
	reFP    = regexp.MustCompile(`"fingerprint":"[0-9a-f]{8}"`) // per-install salted
	reMem   = regexp.MustCompile(`"(available_kb|total_kb|mem_available_kib)":"?[0-9]+"?`)
)

func v1Calls() [][2]string {
	return [][2]string{
		{"status", ""}, {"audit", ""}, {"snapshots", ""}, {"intent_get", ""}, {"secret_list", ""},
		{"audit_v4", ""}, {"nezha_status", ""}, {"render_report", `{"task_id":"t-20261128T010203Z-aaaaaaaa"}`},
		{"task_status", `{"task_id":"t-20261128T010203Z-aaaaaaaa"}`}, {"task_status", `{}`},
		{"task_start_probe", `{"x":1}`}, {"task_start_sync", `{"x":1}`}, {"task_start_nezha_pull", `{"x":1}`},
		{"task_start_apply", `{"generation_id":"bad"}`}, {"task_start_rollback", `{"snapshot":"../x"}`},
		{"intent_set", `{"base_revision":0}`}, {"intent_set", `{"base_revision":99,"intent":{}}`},
		{"secret_set", `{"ref":"x","type":"nope","value":"v"}`}, {"secret_delete", `{"ref":"absent"}`},
		{"inbound_rotate", `{"ref":"absent"}`}, {"inbound_export", `{"listener_id":"absent"}`},
		{"nezha_import", `{"vps_id":8,"nodes":[]}`}, {"nezha_import", `{"vps_id":7,"nodes":["jp9"]}`},
		{"task_start_vps_deploy", `{"vps_id":8,"protocol":"vless-reality","port":443,"sni":"www.example.com","dest":"www.example.com:443","node_name":"jp1","region":"JP","deploy_pat":"nzp_` + `V1COMPAT0000abcdefgh"}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"hysteria2","port":8443,"sni":"","dest":"x.com:443","node_name":"jp2","region":"JP","deploy_pat":"nzp_` + `V1COMPAT0000abcdefgh"}`},
		{"task_start_vps_deploy", `{"vps_id":7,"protocol":"vless-reality","port":80,"sni":"www.example.com","dest":"www.example.com:443","node_name":"jp1","region":"JP","deploy_pat":"nzp_` + `V1COMPAT0000abcdefgh"}`},
		{"task_start_vps_deploy", `{"vps_id":7}`}, {"task_start_vps_deploy", `[]`},
		{"no_such_method", ""},
	}
}

func v1Normalise(raw, root string) any {
	s := reStamp.ReplaceAllString(strings.ReplaceAll(raw, root, "<root>"), "<ts>")
	s = reFP.ReplaceAllString(s, `"fingerprint":"<fp>"`)
	s = reMem.ReplaceAllString(s, `"$1":"<live>"`) // live /proc/meminfo
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return s
	}
	return v
}

func TestV1CompatAgainstV1Golden(t *testing.T) {
	b := nzBox(t)
	// isolate from env caches other tests in the package may write
	b.env = append(b.env, "HOMENET_ENVCHECK_CACHE="+filepath.Join(b.root, "envcache", "env.json"))
	golden := filepath.Join("testdata", "v1-compat.golden.json")
	got := map[string]any{}
	for i, c := range v1Calls() {
		_, raw, rc := b.call(c[0], c[1])
		got[c[0]+"#"+string(rune('a'+i))] = map[string]any{"rc": rc, "body": v1Normalise(raw, b.root)}
	}
	out, _ := exec0list(t, b)
	got["list"] = v1Normalise(out, b.root)
	if os.Getenv("HOMENET_V1COMPAT_RECORD") == "1" {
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
		if k == "list" { // every v1 method and v1 param keeps its type; v2 only adds optional params
			// (added methods, e.g. v1.3 B3b task_start_acme_renew, are pinned by listAdditive in the v2 test)
			gm, wm := g.(map[string]any), w.(map[string]any)
			for m, sig := range wm {
				gs, _ := gm[m].(map[string]any)
				for p, typ := range sig.(map[string]any) {
					if !reflect.DeepEqual(gs[p], typ) {
						t.Fatalf("list: v1 method %s param %s changed", m, p)
					}
				}
			}
			continue
		}
		gb := g.(map[string]any)["body"].(map[string]any)
		stripAdditive(gb, w.(map[string]any)["body"].(map[string]any), v2Additive)
		gj, _ := json.Marshal(g)
		wj, _ := json.Marshal(w)
		if string(gj) != string(wj) {
			t.Fatalf("%s differs from v1:\n v2 %s\n v1 %s", k, gj, wj)
		}
	}
}

func exec0list(t *testing.T, b *cfgBox) (string, error) {
	cmd := exec.Command(os.Args[0], "__rpcd", "list")
	cmd.Env = b.env
	o, err := cmd.Output()
	return string(o), err
}
