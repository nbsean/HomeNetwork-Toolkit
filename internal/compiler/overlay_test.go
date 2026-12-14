// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"strings"
	"testing"
)

// v1.6.0 PR H: the hot-reload overlay replaces only the homenet-owned
// sections of OpenClash's running copy and keeps everything else byte for
// byte; HotReloadable tells hot (owned sections only) from restart.

// running copy in the shape OpenClash's YAML dump writes (sequences at the
// key's indent, unquoted scalars, injected keys and provider).
const ovRunning = `mixed-port: 7893
mode: rule
dns:
  enable: true
  listen: 0.0.0.0:7874
  nameserver-policy:
    rule-set:old_domain:
    - https://doh.example/dns-query
  fake-ip-filter:
  - "*.lan"
proxies: []
proxy-providers:
  sub_a:
    type: http
    url: https://old.invalid/a
proxy-groups:
- name: Proxies
  type: fallback
  proxies:
  - DIRECT
rule-providers:
  old_domain:
    type: http
    behavior: domain
  oc-cn-domain:
    type: http
    behavior: domain
rules:
- RULE-SET,old_domain,Proxies
- MATCH,Proxies
secret: run-secret-123
external-controller: 0.0.0.0:9090
tun:
  enable: false
`

// a generated config (homenet emitter format)
const ovGen = `mixed-port: 7893
mode: rule
dns:
  enable: true
  listen: 0.0.0.0:7874
  nameserver-policy:
    "rule-set:new_domain": ["https://doh.example/dns-query"]
  fake-ip-filter:
    - "*.lan"
    - "+.new.example"
proxies: []
proxy-providers:
  sub_a:
    type: http
    url: "https://new.invalid/a"
proxy-groups:
  - name: "Proxies"
    type: url-test
    use:
      - "sub_a"
rule-providers:
  new_domain:
    type: http
    behavior: domain
rules:
  - "RULE-SET,new_domain,Proxies"
  - "MATCH,Proxies"
`

func TestOverlayReplacesOwnedKeepsRest(t *testing.T) {
	out, ok := Overlay([]byte(ovRunning), []byte(ovGen), false)
	if !ok {
		t.Fatal("overlay refused")
	}
	s := string(out)
	for _, keep := range []string{"secret: run-secret-123\n", "external-controller: 0.0.0.0:9090\n", "tun:\n  enable: false\n",
		"  listen: 0.0.0.0:7874\n", "mixed-port: 7893\n", "  oc-cn-domain:\n    type: http\n    behavior: domain\n"} {
		if !strings.Contains(s, keep) {
			t.Fatalf("lost %q:\n%s", keep, s)
		}
	}
	for _, want := range []string{`url: "https://new.invalid/a"`, `- "RULE-SET,new_domain,Proxies"`, `"rule-set:new_domain"`, `- "+.new.example"`, "type: url-test"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q:\n%s", want, s)
		}
	}
	for _, gone := range []string{"old.invalid", "rule-set:old_domain", "  old_domain:"} {
		if strings.Contains(s, gone) {
			t.Fatalf("stale %q:\n%s", gone, s)
		}
	}
	if strings.Index(s, "secret:") < strings.Index(s, "rules:") {
		t.Fatal("key order changed")
	}
}

func TestOverlaySmartRewrite(t *testing.T) {
	out, _ := Overlay([]byte(ovRunning), []byte(ovGen), true)
	if !strings.Contains(string(out), "    type: smart\n") || strings.Contains(string(out), "type: url-test") {
		t.Fatalf("smart switch not applied:\n%s", out)
	}
}

func TestOverlayRefusesWithoutRunningSections(t *testing.T) {
	if _, ok := Overlay([]byte("mode: rule\n"), []byte(ovGen), false); ok {
		t.Fatal("a running copy without rules / groups must refuse")
	}
}

func TestHotReloadable(t *testing.T) {
	g2 := strings.Replace(ovGen, "new.invalid", "newer.invalid", 1)
	g2 = strings.Replace(g2, `"+.new.example"`, `"+.newer.example"`, 1)
	if !HotReloadable([]byte(ovGen), []byte(g2)) {
		t.Fatal("owned-only change must be hot")
	}
	for _, c := range []string{strings.Replace(ovGen, "mixed-port: 7893", "mixed-port: 7894", 1),
		strings.Replace(ovGen, "  listen: 0.0.0.0:7874", "  listen: 0.0.0.0:7875", 1),
		ovGen + "listeners:\n  - name: in\n", strings.Replace(ovGen, "mode: rule\n", "mode: rule\nipv6: false\n", 1)} {
		if HotReloadable([]byte(ovGen), []byte(c)) {
			t.Fatalf("non-owned change must restart:\n%s", c)
		}
	}
}

func TestOverlayReplacesOnlyHomeNetInlineDNS(t *testing.T) {
	d := businessDoc()
	delete(d, "personal_ref")
	d["custom_rules"] = []any{}
	running := dnsText(t, d)
	g := asMap(d["general"])
	g["disabled_rules"] = map[string]any{"@ads": true, "@downloads": true, "@apple_cdn": true, "@steam_cn": true, "telegram": true}
	off := dnsText(t, d)
	original := reparseText(t, running)
	changed := reparseText(t, off)
	if len(original.inlineDNS) == 0 || len(changed.inlineDNS) == 0 {
		t.Fatal("expected DNS providers")
	}
	for _, pair := range [][2]string{{running, off}, {off, running}, {running, dnsText(t, fixtureDoc())}} {
		prev := strings.Replace(pair[0], "rule-providers:\n", "rule-providers:\n  oc-cn-domain:\n    type: http\n    behavior: domain\n", 1)
		out, ok := Overlay([]byte(prev), []byte(pair[1]), false)
		if !ok {
			t.Fatal("overlay rejected")
		}
		actual := reparseText(t, string(out))
		want := reparseText(t, pair[1])
		if actual.ruleSets["oc-cn-domain"] != "domain" || len(actual.inlineDNS) != len(want.inlineDNS) || !sameDNS(actual.dns, want.dns) {
			t.Fatal("stale DNS table or discarded OpenClash provider")
		}
		for key, items := range want.inlineDNS {
			if !sameList(items, actual.inlineDNS[key]) {
				t.Fatal("stale inline payload")
			}
		}
	}
}
