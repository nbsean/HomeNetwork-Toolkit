//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v1.5.0 PR L: web_config (read) / web_config_set (admin) manage only the
// dedicated homenet-web console instance: UCI homenet_web.main.enabled /
// .port and a restart of that one init script. Ports colliding with 80 /
// 443, the running proxy core's controller / proxy / DNS ports or an intent
// listener are refused before anything is written.

type webBox struct {
	*cfgBox
	bin, uciLog, initLog, uciState string
}

func newWebBox(t *testing.T) *webBox {
	c := newCfgBox(t)
	w := &webBox{cfgBox: c, bin: filepath.Join(c.root, "wbin"), uciLog: filepath.Join(c.root, "uci.log"),
		initLog: filepath.Join(c.root, "init.log"), uciState: filepath.Join(c.root, "uci.state")}
	os.MkdirAll(w.bin, 0o700)
	os.WriteFile(w.uciState, []byte("enabled=1\nport=8090\n"), 0o600)
	writeWebExec(t, filepath.Join(w.bin, "uci"), `#!/bin/sh
printf '%s\n' "$*" >> '`+w.uciLog+`'
st='`+w.uciState+`'
case "$*" in
  "-q get homenet_web.main.enabled") sed -n 's/^enabled=//p' "$st";;
  "-q get homenet_web.main.port") sed -n 's/^port=//p' "$st";;
  "-q get homenet_web.main") grep -q . "$st" && echo homenet_web || exit 1;;
  "set homenet_web.main.enabled="*) v=${1#*=}; sed -i "s/^enabled=.*/enabled=$v/" "$st";;
  "set homenet_web.main.port="*) v=${1#*=}; sed -i "s/^port=.*/port=$v/" "$st";;
  "commit homenet_web") ;;
  "-q get openclash.config.config_path") cat '`+filepath.Join(c.root, "cfgpath")+`' 2>/dev/null;;
  *) exit 1;;
esac
`)
	writeWebExec(t, filepath.Join(w.bin, "ubus"), `#!/bin/sh
echo '{"homenet-web":{"instances":{"homenet-web":{"running":true,"pid":77}}}}'
`)
	writeWebExec(t, filepath.Join(w.bin, "homenet-web-init"), `#!/bin/sh
printf '%s\n' "$*" >> '`+w.initLog+`'
`)
	occfg := filepath.Join(c.root, "oc", "config", "HomeNet-v4.yaml")
	os.MkdirAll(filepath.Dir(occfg), 0o700)
	os.WriteFile(occfg, []byte("mixed-port: 7893\nredir-port: 7892\ntproxy-port: 7895\nsocks-port: 7891\nexternal-controller: 0.0.0.0:9093\ndns:\n  listen: 0.0.0.0:7874\n"), 0o600)
	os.WriteFile(filepath.Join(c.root, "cfgpath"), []byte(occfg+"\n"), 0o600)
	w.env = append(w.env, "PATH="+w.bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOMENET_WEB_INIT="+filepath.Join(w.bin, "homenet-web-init"), "HOMENET_WEB_RESTART_DELAY=0")
	return w
}

func writeWebExec(t *testing.T, p, body string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (w *webBox) log(p string) string { b, _ := os.ReadFile(p); return string(b) }

// Both enable and disable reply before their detached init script runs.
// Wait for each complete log line so the last writer cannot race TempDir cleanup.
func (w *webBox) waitRestarts(t *testing.T, count int) {
	t.Helper()
	want := strings.Repeat("restart\n", count)
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := w.log(w.initLog)
		if got == want {
			return
		}
		if !strings.HasPrefix(want, got) || time.Now().After(deadline) {
			t.Fatalf("homenet-web init calls: got %q, want %q", got, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWebConfigRead(t *testing.T) {
	w := newWebBox(t)
	m := w.ok("web_config", map[string]any{})
	if m["enabled"] != true || m["port"] != float64(8090) || m["running"] != true || m["present"] != true {
		t.Fatalf("web_config %v", m)
	}
	if strings.Contains(w.log(w.uciLog), "set ") || w.log(w.initLog) != "" {
		t.Fatal("web_config must not write or restart")
	}
}

func TestWebConfigSetWritesOnlyHomenetWeb(t *testing.T) {
	w := newWebBox(t)
	m := w.ok("web_config_set", map[string]any{"enabled": true, "port": 8443})
	w.waitRestarts(t, 1)
	if m["port"] != float64(8443) || m["enabled"] != true {
		t.Fatalf("reply %v", m)
	}
	ul := w.log(w.uciLog)
	for _, line := range strings.Split(strings.TrimSpace(ul), "\n") {
		if (strings.HasPrefix(line, "set ") || strings.HasPrefix(line, "commit ")) &&
			!strings.HasPrefix(line, "set homenet_web.main.") && line != "commit homenet_web" {
			t.Fatalf("foreign uci write %q", line)
		}
	}
	if !strings.Contains(ul, "set homenet_web.main.port=8443") || !strings.Contains(ul, "commit homenet_web") {
		t.Fatalf("uci log:\n%s", ul)
	}
	w.ok("web_config_set", map[string]any{"enabled": false, "port": 8443})
	w.waitRestarts(t, 2)
	if !strings.Contains(w.log(w.uciLog), "set homenet_web.main.enabled=0") {
		t.Fatal("disable not written")
	}
}

func TestWebConfigSetRefusesConflicts(t *testing.T) {
	w := newWebBox(t)
	for _, c := range []struct {
		in   string
		code string
	}{
		{`{"enabled":true,"port":80}`, "E_VALIDATION"},
		{`{"enabled":true,"port":443}`, "E_VALIDATION"},
		{`{"enabled":true,"port":1023}`, "E_VALIDATION"},
		{`{"enabled":true,"port":65536}`, "E_VALIDATION"},
		{`{"enabled":true,"port":9093}`, "E_VALIDATION"}, // running controller
		{`{"enabled":true,"port":7893}`, "E_VALIDATION"}, // mixed
		{`{"enabled":true,"port":7874}`, "E_VALIDATION"}, // dns listen
		{`{"enabled":true,"port":9090}`, "E_VALIDATION"}, // default controller port, always reserved
		{`{"enabled":"yes","port":8090}`, "E_INVALID_PARAM"},
		{`{"port":8090}`, "E_INVALID_PARAM"},
	} {
		m := w.fail("web_config_set", c.in, c.code)
		if c.code == "E_VALIDATION" && (m["path"] != nil && m["path"] != "port") {
			t.Fatalf("%s: path %v", c.in, m["path"])
		}
	}
	if strings.Contains(w.log(w.uciLog), "set ") || w.log(w.initLog) != "" {
		t.Fatalf("a refused change must write nothing:\n%s", w.log(w.uciLog))
	}
}

func TestWebConfigSetRefusesIntentListenerPort(t *testing.T) {
	w := newWebBox(t)
	ib := inboundBox(t) // vault with the listener credentials
	ib.rotate("in_rv", "vless-reality")
	ib.rotate("in_tj", "trojan")
	ib.ok("intent_set", map[string]any{"base_revision": 0, "intent": inboundIntent()}) // listeners on 24443 / 24444
	w.env = append(w.env, "HOMENET_ETC="+ib.etc)
	w.fail("web_config_set", `{"enabled":true,"port":24444}`, "E_VALIDATION")
	m := w.ok("web_config", map[string]any{})
	found := false
	for _, p := range m["reserved_ports"].([]any) {
		found = found || p == float64(24443)
	}
	if !found {
		t.Fatalf("reserved ports miss the listener: %v", m["reserved_ports"])
	}
}
