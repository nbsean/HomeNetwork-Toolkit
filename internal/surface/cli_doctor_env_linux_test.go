//go:build linux

package surface

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCLIDoctorEnvWithStubs: `doctor --env` over bin stubs. The core stub
// answers -v and decodes the in-memory -t config, failing only the
// hysteria2 probe; nothing is written but the 0600 cache, which status
// then reports as env (cache present, doctor_env, probe_state done).
func TestCLIDoctorEnvWithStubs(t *testing.T) {
	b := newCLIBox(t)
	bin := filepath.Join(b.root, "bin")
	os.MkdirAll(bin, 0o700)
	core := filepath.Join(b.oc, "core", "clash_meta")
	os.MkdirAll(filepath.Dir(core), 0o700)
	stub(t, filepath.Dir(core), "clash_meta", `case "$1" in
-v) echo "Mihomo Meta v1.19.34 linux amd64 with go1.24.4"; exit 0 ;;
-t) [ "$2" = "-config" ] || exit 9
    cfg=$(printf '%s' "$3" | base64 -d) || exit 8
    printf '%s\n' "$cfg" >> "$PROBE_LOG"
    case "$cfg" in *"type: hysteria2"*) exit 1 ;; esac
    exit 0 ;;
esac
exit 7
`)
	stub(t, bin, "fw4", "exit 0\n")
	mem := filepath.Join(b.root, "meminfo")
	os.WriteFile(mem, []byte("MemTotal: 250000 kB\nMemAvailable: 120000 kB\n"), 0o600)
	cache := filepath.Join(b.root, "run", "homenet", "envcheck.json")
	plog := filepath.Join(b.root, "probe.log")
	env := append(append([]string{}, b.env...), "CORE_BIN="+core, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOMENET_PROC_MEMINFO="+mem, "HOMENET_ENVCHECK_CACHE="+cache, "PROBE_LOG="+plog, "HOMENET_ETC="+filepath.Join(b.root, "etc"))
	o, e, rc := cliRun(t, env, "doctor", "--env")
	if rc != 0 || e != "" || strings.Count(o, "\n") != 1 {
		t.Fatalf("doctor --env rc=%d out=%q err=%q", rc, o, e)
	}
	var d map[string]any
	if err := json.Unmarshal([]byte(o), &d); err != nil {
		t.Fatal(err)
	}
	caps, _ := d["capabilities"].(map[string]any)
	if d["probe_state"] != "done" || d["source"] != "doctor_env" || d["firewall"] != "fw4" || d["mem_available_kib"] != float64(120000) ||
		caps["smart"] != "supported" || caps["hysteria2"] != "unsupported" || caps["trojan_in"] != "supported" {
		t.Fatalf("env: %s", o)
	}
	if _, ok := d["core_fp"]; ok || strings.Contains(o, b.root) {
		t.Fatalf("doctor --env must not print paths or the core fingerprint: %s", o)
	}
	if lg, _ := os.ReadFile(plog); strings.Count(string(lg), "rules:") != 5 {
		t.Fatalf("want 5 serial probes, log:\n%s", lg)
	}
	st, err := os.Stat(cache)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("cache: %v %v", err, st)
	}
	if ents, _ := os.ReadDir(filepath.Dir(cache)); len(ents) != 1 {
		t.Fatalf("cache dir holds %d entries", len(ents))
	}
	rb := newRPCBox(t)
	rb.env = append(rb.env, "HOMENET_ENVCHECK_CACHE="+cache)
	m, _, _ := rb.call("status", "{}")
	se, _ := m["env"].(map[string]any)
	if se["cache_state"] != "present" || se["source"] != "doctor_env" || se["probe_state"] != "done" || se["stale"] != false {
		t.Fatalf("status.env: %v", se)
	}
	rb.env = append(rb.env, "HOMENET_ENVCHECK_CACHE="+filepath.Join(b.root, "absent.json"))
	m, _, _ = rb.call("status", "{}")
	if se, _ = m["env"].(map[string]any); se["state"] != "not_checked" || se["cache_state"] != "missing" {
		t.Fatalf("status.env missing: %v", se)
	}
}
