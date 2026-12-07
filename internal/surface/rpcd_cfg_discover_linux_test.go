//go:build linux

package surface

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
)

// v2.2.0: discovered nodes are listed by nezha_status (names, protocols,
// ports, imported flag; never a credential) and imported only through
// nezha_import with source "discovered" (same lock, same write order).

func writeCachedDiscovered(t *testing.T, etc string, id int, raw []byte) {
	os.MkdirAll(nezha.CacheDir(etc), 0o700)
	os.Chmod(filepath.Join(etc, "cache"), 0o700)
	if err := os.WriteFile(nezha.DiscoveredFile(etc, id), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNezhaImportDiscoveredSource(t *testing.T) {
	b := nzBox(t)
	any1 := map[string]any{"name": "ex_at_8443", "region": "US", "protocol": "anytls", "server": "198.51.100.8", "port": "8443",
		"password": "SynthAnyPw-0001", "sni": "fixture.example.com", "fingerprint": "chrome"}
	writeCachedDiscovered(t, b.etc, 7, nzExport(t, 7, nzNode("ex_vr_443"), any1))
	// listed with the imported flag, no credential
	st := b.ok("nezha_status", map[string]any{})
	v := st["vps"].([]any)[0].(map[string]any)
	d, _ := v["discovered"].(map[string]any)
	if d == nil || len(d["nodes"].([]any)) != 2 {
		t.Fatalf("discovered %v", v)
	}
	if _, has := v["nodes"]; !has { // v2.3.0: the managed-node status key is always present (null without a status file)
		t.Fatalf("nodes key missing: %v", v)
	}
	_, raw, _ := b.call("nezha_status", "{}")
	for _, bad := range []string{nzNodeUUID, "SynthAnyPw-0001", strings.Repeat("D", 43)} {
		if strings.Contains(raw, bad) {
			t.Fatal("nezha_status carries a discovered credential")
		}
	}
	// the regular export source does not see the discovered nodes
	b.fail("nezha_import", `{"vps_id":7,"nodes":["ex_at_8443"]}`, "E_NOT_FOUND")
	b.fail("nezha_import", `{"vps_id":7,"source":"other"}`, "E_VALIDATION")
	m := b.ok("nezha_import", map[string]any{"vps_id": 7, "nodes": []any{"ex_at_8443"}, "source": "discovered"})
	id := nezha.NodeID(7, "ex_at_8443")
	if strings.Join(toStrings(m["imported"]), ",") != id || m["source"] != "discovered" {
		t.Fatalf("import %v", m)
	}
	sec, _ := os.ReadFile(filepath.Join(b.etc, "secrets.yaml"))
	doc, _ := os.ReadFile(filepath.Join(b.etc, "intent.json"))
	if !strings.Contains(string(sec), id+":") || !strings.Contains(string(doc), `"node_ref": "`+id+`"`) || strings.Contains(string(doc), "SynthAnyPw") {
		t.Fatal("import write order / intent content")
	}
	st = b.ok("nezha_status", map[string]any{})
	for _, x := range st["vps"].([]any)[0].(map[string]any)["discovered"].(map[string]any)["nodes"].([]any) {
		n := x.(map[string]any)
		if n["imported"] != (n["name"] == "ex_at_8443") {
			t.Fatalf("imported flag %v", n)
		}
	}
}
