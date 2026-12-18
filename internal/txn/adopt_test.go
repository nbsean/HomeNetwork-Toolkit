// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v1.6.0 PR D: adoption apply refuses before any write unless the operator
// confirmed exactly the current report and it has no blocker; a failure
// after the writes undoes them.

const adoptSrc = `mode: rule
proxy-providers:
  P1:
    type: http
    url: "https://adopt-txn.invalid/s"
proxy-groups:
  - name: Proxies
    type: select
    proxies: [HK]
  - name: HK
    type: url-test
    use: [P1]
    filter: "(?i)hk"
rule-providers:
  ai_set:
    type: http
    behavior: classical
    format: text
    url: "https://adopt-txn.invalid/ai.txt"
rules:
  - RULE-SET,ai_set,Proxies
  - MATCH,Proxies
`

// uciRec records every uci call and answers the reads.
type uciRec struct {
	calls []string
	vals  map[string]string
}

func (u *uciRec) Run(_ context.Context, name string, args []string, _ []byte) ([]byte, []byte, int, error) {
	u.calls = append(u.calls, name+" "+strings.Join(args, " "))
	if name == "uci" && len(args) == 3 && args[0] == "-q" && args[1] == "get" {
		if v, ok := u.vals[args[2]]; ok {
			return []byte(v + "\n"), nil, 0, nil
		}
		return nil, nil, 1, nil
	}
	if name == "uci" && len(args) == 2 && args[0] == "export" {
		return []byte("package " + args[1] + "\n"), nil, 0, nil
	}
	return nil, nil, 0, nil
}

func (u *uciRec) writes() []string {
	var w []string
	for _, c := range u.calls {
		if strings.HasPrefix(c, "uci set") || strings.HasPrefix(c, "uci commit") || strings.HasPrefix(c, "uci import") || strings.Contains(c, "openclash start") || strings.Contains(c, "openclash stop") {
			w = append(w, c)
		}
	}
	return w
}

func adoptEngine(t *testing.T) (*Engine, *uciRec, AdoptReq) {
	t.Helper()
	e, _ := newEngine(t, t.TempDir())
	e.Env.ApplyAllowNonroot = true
	e.EtcDir = filepath.Join(t.TempDir(), "etc")
	rec := &uciRec{vals: map[string]string{"openclash.config.router_self_proxy": "0", "openclash.config.enable_redirect_dns": "2"}}
	e.Run = rec
	src := filepath.Join(t.TempDir(), "main.yaml")
	os.WriteFile(src, []byte(adoptSrc), 0o600)
	ow := filepath.Join(t.TempDir(), "ow.sh")
	os.WriteFile(ow, []byte("#!/bin/sh\necho x\n"), 0o700)
	in := compiler.AdoptInput{Config: []byte(adoptSrc), UCI: map[string]string{"router_self_proxy": "0", "enable_redirect_dns": "2", "enable_custom_dns": "1"},
		Hooks: compiler.AdoptHooks{OverwriteLines: 1}}
	conf := compiler.Adopt(in).Report["confirm"].(string)
	return e, rec, AdoptReq{Input: in, Confirm: conf, SourcePath: src, Overwrite: ow}
}

func TestAdoptRefusesBeforeAnyWrite(t *testing.T) {
	cases := []struct {
		name, reason string
		fn           func(e *Engine, r *AdoptReq)
	}{
		{"stale confirm", "stale_preview", func(_ *Engine, r *AdoptReq) { r.Confirm = "000000000000" }},
		{"blocker", "blockers", func(_ *Engine, r *AdoptReq) { // no usable upstream (http:// provider only)
			r.Input.Config = []byte(strings.Replace(adoptSrc, "https://adopt-txn.invalid/s", "http://adopt-txn.invalid/s", 1))
			r.Confirm = compiler.Adopt(r.Input).Report["confirm"].(string)
		}},
		{"already v4", "already_v4", func(e *Engine, _ *AdoptReq) {
			os.MkdirAll(e.EtcDir, 0o700)
			os.WriteFile(intent.Path(e.EtcDir), []byte("{}"), 0o600)
		}},
	}
	for _, c := range cases {
		e, rec, req := adoptEngine(t)
		c.fn(e, &req)
		if code := e.Adopt(context.Background(), req); code == ExitOK || e.AdoptReason() != c.reason {
			t.Fatalf("%s: code=%d reason=%q", c.name, code, e.AdoptReason())
		}
		if w := rec.writes(); len(w) != 0 {
			t.Fatalf("%s: writes before refusal: %v", c.name, w)
		}
		if _, err := os.Stat(filepath.Join(e.Env.BackupDir, "adopt-last")); err == nil {
			t.Fatalf("%s: backup written before refusal", c.name)
		}
		if isFile(req.Overwrite + ".homenet-disabled") {
			t.Fatalf("%s: hook touched", c.name)
		}
	}
}

// TestAdoptSyncFailureUndoesWrites: the sync step fails (no staging / no
// skeleton in the test env), so the adoption must remove the intent and the
// vault, re-enable the overwrite script and leave the backup.
func TestAdoptSyncFailureUndoesWrites(t *testing.T) {
	e, rec, req := adoptEngine(t)
	e.Env.OpenClashDir = t.TempDir()
	req.CachePaths = map[string]string{"P1": "fresh.yaml"}
	if err := os.WriteFile(filepath.Join(e.Env.OpenClashDir, "fresh.yaml"), []byte("proxies:\n  - {name: clean}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code := e.Adopt(context.Background(), req)
	if hits, _ := filepath.Glob(filepath.Join(e.providerDir(), lkgGlob)); len(hits) != 0 {
		t.Fatal("failed precheck seeded live provider for a later same-name retry")
	}
	if code == ExitOK || e.AdoptReason() != "sync_failed" {
		t.Fatalf("code=%d reason=%q", code, e.AdoptReason())
	}
	if isFile(intent.Path(e.EtcDir)) || isFile(vault.Path(e.EtcDir)) {
		t.Fatal("intent / vault left behind")
	}
	if !isFile(req.Overwrite) || isFile(req.Overwrite+".homenet-disabled") {
		t.Fatal("overwrite script not restored")
	}
	name := markerRef(filepath.Join(e.Env.BackupDir, "adopt-last"))
	man, err := os.ReadFile(filepath.Join(e.Env.BackupDir, name, "MANIFEST.sha256"))
	if err != nil || !strings.Contains(string(man), "uci-openclash.txt") || !strings.Contains(string(man), "source.yaml") || !strings.Contains(string(man), "overwrite.sh") {
		t.Fatalf("backup manifest: %v %s", err, man)
	}
	for _, c := range rec.calls {
		if strings.Contains(c, "router_self_proxy=") || strings.Contains(c, "network") || strings.Contains(c, "firewall") {
			t.Fatalf("forbidden write: %s", c)
		}
	}
}

func TestAdoptExtraUCIOnlyWhileAdopting(t *testing.T) {
	if len(adoptExtraUCI) != 1 || adoptExtraUCI[0] != [2]string{"enable_custom_dns", "0"} {
		t.Fatalf("adoptExtraUCI = %v", adoptExtraUCI)
	}
	for _, kv := range uciManagedKeys {
		if kv[0] == "router_self_proxy" {
			t.Fatal("router_self_proxy must never be a managed key")
		}
	}
}

// v2.0.0 (rehearsal finding): a stock router in redirect mode 1 keeps a
// dnsmasq upstream pointing at the core; the cutover to mode 2 makes
// OpenClash drop it. That is not a violation; with mode 2 already in place
// any dnsmasq change still is.
func TestAdoptInvariantDnsmasqOnlyWhenAlreadyMode2(t *testing.T) {
	for _, tc := range []struct {
		before, now string
		servers     int
		want        string
	}{
		{"1", "", 1, ""},
		{"2", "", 1, "dnsmasq_server"},
		{"2", "a#1", 1, ""},
	} {
		e, rec, _ := adoptEngine(t)
		rec.vals["openclash.config.router_self_proxy"] = "1"
		rec.vals["openclash.config.enable_redirect_dns"] = "2"
		if tc.now != "" {
			rec.vals["dhcp.@dnsmasq[0].server"] = tc.now
		}
		in := compiler.AdoptInput{UCI: map[string]string{"router_self_proxy": "1", "enable_redirect_dns": tc.before}, Hooks: compiler.AdoptHooks{DnsmasqServers: tc.servers}}
		if got := e.invariantViolation(context.Background(), in); got != tc.want {
			t.Fatalf("before=%s now=%q: got %q want %q", tc.before, tc.now, got, tc.want)
		}
	}
}
