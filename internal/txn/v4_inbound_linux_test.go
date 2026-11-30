//go:build linux

package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/inbound"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// T-C V2-3: sync/apply with an inbound listener. router_addrs come from a
// `ubus` stub; the firewall is only ever read: the firewall/network config
// files and every ruleset dump are byte-identical before and after.

const ubusDump = `{"interface":[{"interface":"lan","up":true,"ipv4-address":[{"address":"192.168.1.1","mask":24}]}]}`

func writeInboundV4(t *testing.T, etc string) {
	t.Helper()
	writeV4(t, etc, v4Doc(true), 1)
	st, _ := vault.Load(etc)
	f, err := inbound.Generate("ss2022", "")
	if err != nil {
		t.Fatal(err)
	}
	st.Put("in_ss", vault.Cred{Type: vault.TypeInboundCred, Fields: f}, "2026-01-01T00:00:00Z")
	if err := vault.Save(etc, st); err != nil {
		t.Fatal(err)
	}
	doc := v4Doc(true)
	doc["inbound"] = map[string]any{"enabled": true, "lan_allow": []any{"192.168.1.0/24"}, "listeners": []any{
		map[string]any{"id": "ss", "mode": "public", "protocol": "ss2022", "listen": "0.0.0.0", "port": 24000, "cred_ref": "in_ss"}}}
	res := intent.Validate(doc, st)
	if len(res.Errors) > 0 {
		t.Fatalf("doc invalid: %v", res.Errors)
	}
	if err := intent.Save(etc, res.Doc, 2); err != nil {
		t.Fatal(err)
	}
}

// rulesets is the firewall surface: config files plus the nft / iptables
// ruleset dumps of stub tools that log every invocation.
func (b *v4box) firewallState(t *testing.T) string {
	parts := []string{}
	for _, f := range []string{"firewall", "network"} {
		parts = append(parts, shaOf(t, filepath.Join(b.root, "etc", "config", f)))
	}
	parts = append(parts, shaOf(t, filepath.Join(b.root, "nft.log")), shaOf(t, filepath.Join(b.root, "ipt.log")))
	return strings.Join(parts, ",")
}

func TestV4InboundSyncApplyFirewallUntouched(t *testing.T) {
	b := newV4Box(t)
	writeInboundV4(t, b.etc)
	os.WriteFile(filepath.Join(b.root, "etc", "config", "firewall"), []byte("config zone\n\toption name 'wan'\n"), 0o600)
	os.WriteFile(filepath.Join(b.root, "etc", "config", "network"), []byte("config interface 'lan'\n"), 0o600)
	writeExec(t, filepath.Join(b.bin, "ubus"), "#!/bin/sh\n[ \"$*\" = 'call network.interface dump' ] || exit 2\nprintf '%s' '"+ubusDump+"'\n")
	for _, tool := range []string{"nft", "iptables", "ip6tables", "fw4", "fw3"} {
		writeExec(t, filepath.Join(b.bin, tool), "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+filepath.Join(b.root, map[bool]string{true: "nft.log", false: "ipt.log"}[tool == "nft"])+"'\n")
	}
	fwBefore := b.firewallState(t)
	se, ss := b.engine(true)
	if code := se.Sync(context.Background()); code != 0 {
		t.Fatalf("v4 sync: %d\n%s", code, ss.text())
	}
	se.Close()
	gen := se.GenerationOut
	syncLog := ss.text()
	m, _ := compiler.Active(compiler.StagingDir(b.staging))
	raw, _ := os.ReadFile(filepath.Join(compiler.StagingDir(b.staging), "generations", m.GenerationID, compiler.ConfigName))
	if !strings.Contains(string(raw), `rule: "hn_in_ss"`) || !strings.Contains(string(raw), `- "IP-CIDR,192.168.1.1/32,REJECT"`) {
		t.Fatal("staged config lacks the isolated listener")
	}
	e, s := b.engine(true)
	e.GenerationID = gen
	if code := e.Apply(context.Background()); code != 0 {
		t.Fatalf("apply: %d\n%s", code, s.text())
	}
	e.Close()
	// Core assertion (hard): zero firewall writes.
	if b.firewallState(t) != fwBefore {
		t.Fatal("firewall / network / ruleset state changed")
	}
	log, _ := os.ReadFile(b.uciLog)
	for _, ln := range strings.Split(strings.TrimSpace(string(log)), "\n") {
		if (strings.Contains(ln, "firewall") || strings.Contains(ln, "network")) && ln != "-q show firewall" {
			t.Fatalf("uci call touches firewall/network: %q", ln)
		}
	}
	// The read-only WAN check reports either the manual-open notice or the
	// unopened port (the uci stub here answers every query with "0").
	if txt := syncLog + s.text(); !strings.Contains(txt, "绝不修改防火墙") && !strings.Contains(txt, "24000") {
		t.Fatal("WAN port hint missing")
	}
}

func TestV4InboundSyncFailsClosedWithoutRouterAddrs(t *testing.T) {
	b := newV4Box(t)
	writeInboundV4(t, b.etc)
	writeExec(t, filepath.Join(b.bin, "ubus"), "#!/bin/sh\nexit 4\n")
	e, s := b.engine(true)
	code := e.Sync(context.Background())
	e.Close()
	if code != ExitErr || !strings.Contains(s.text(), "inbound_router_addrs") {
		t.Fatalf("want fail-closed, got %d\n%s", code, s.text())
	}
	if _, err := compiler.Active(compiler.StagingDir(b.staging)); err == nil {
		t.Fatal("no generation may be staged")
	}
}
