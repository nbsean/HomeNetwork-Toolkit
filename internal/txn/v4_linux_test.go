//go:build linux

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

// v4 branch of sync/apply (T-C V2-2): mode tri-state, the locked E_STALE
// re-check with zero side effects, the A10 UCI derivation and the
// firewall/network write ban. Synthetic credentials only.

func v4Doc(ipv6 bool) map[string]any {
	return map[string]any{
		"schema_version": 1,
		"airports":       []any{map[string]any{"id": "a", "role": "standard", "priority": 1, "subscription_ref": "sub_url"}},
		"self_nodes": []any{map[string]any{"id": "hk1", "region": "HK", "node_ref": "node_hk", "mode": "relay",
			"via": map[string]any{"role": "standard"}}},
		"self_pools": []any{map[string]any{"id": "main", "members": []any{"hk1"}}},
		"general":    map[string]any{"ipv6": ipv6, "default_landing_pool": "main"},
		"sensitive":  map[string]any{"ai": map[string]any{"pools": []any{"main"}}},
		"inbound":    map[string]any{"enabled": false, "lan_allow": []any{}, "listeners": []any{}},
	}
}

// writeV4 writes intent.json (revision rev) + secrets.yaml into etc.
func writeV4(t *testing.T, etc string, doc map[string]any, rev int) {
	t.Helper()
	os.MkdirAll(etc, 0o700)
	st, err := vault.Load(etc)
	if err != nil {
		t.Fatal(err)
	}
	if st.Len() == 0 {
		st.Put("sub_url", vault.Cred{Type: vault.TypeURL, Value: "https://sub.example.net/x"}, "2026-01-01T00:00:00Z")
		st.Put("node_hk", vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"protocol": "anytls", "server": "203.0.113.9",
			"port": "443", "password": "SynthPw-v4-canary"}}, "2026-01-01T00:00:00Z")
		if err := vault.Save(etc, st); err != nil {
			t.Fatal(err)
		}
	}
	res := intent.Validate(doc, st)
	if len(res.Errors) > 0 {
		t.Fatalf("doc invalid: %v", res.Errors)
	}
	if err := intent.Save(etc, res.Doc, rev); err != nil {
		t.Fatal(err)
	}
}

// v4box is the bare sandbox (no intent yet, no staged generation): the
// tests write their own intent and sync.
type v4box struct{ *box }

func newV4Box(t *testing.T) *v4box { return &v4box{box: newBareBox(t)} }

func (b *v4box) v4Target() string { return b.liveCfg }

// snapshot of every side-effect surface: backups, live files, init log,
// uci log, v4 target.
func (b *v4box) effects() string {
	parts := []string{shaOf(b.t, b.initLog), shaOf(b.t, b.uciLog), shaOf(b.t, b.v4Target())}
	for k, v := range b.stateFiles() {
		parts = append(parts, k+"="+v)
	}
	l := b.liveSHAs()
	return strings.Join(append(parts, l[:]...), ",")
}

func (b *v4box) liveOnly() string {
	l := b.liveSHAs()
	return strings.Join(append([]string{shaOf(b.t, b.initLog), shaOf(b.t, b.uciLog), shaOf(b.t, b.v4Target())}, l[:]...), ",")
}

func (b *v4box) sync(t *testing.T) string {
	t.Helper()
	e, s := b.engine(true)
	defer e.Close()
	if code := e.Sync(context.Background()); code != 0 {
		t.Fatalf("v4 sync: %d\n%s", code, s.text())
	}
	if !compiler.ValidGenerationID(e.GenerationOut) {
		t.Fatalf("sync must report the generation: %q", e.GenerationOut)
	}
	return e.GenerationOut
}

func TestV4SyncStagesWithoutTouchingLive(t *testing.T) {
	b := newV4Box(t)
	writeV4(t, b.etc, v4Doc(true), 1)
	// The tx lock file in BACKUP_DIR is created by sync (as in v3); only the
	// live files, uci/init logs and the v4 target are compared here.
	live := b.liveOnly()
	gen := b.sync(t)
	if b.liveOnly() != live {
		t.Fatal("v4 sync must not touch live files")
	}
	m, err := compiler.Active(compiler.StagingDir(b.staging))
	if err != nil || m.GenerationID != gen {
		t.Fatalf("active generation: %v %+v", err, m)
	}
}

func TestV4InvalidIntentRefusesSyncAndApplyZeroWrites(t *testing.T) {
	for name, body := range map[string]string{"corrupt": "{", "schema": `{"schema_version": 9}`, "invalid": `{"airports": []}`} {
		b := newV4Box(t)
		os.MkdirAll(b.etc, 0o700)
		os.WriteFile(intent.Path(b.etc), []byte(body), 0o600)
		before, gens := b.effects(), b.gens()
		for _, run := range []func(*Engine) int{
			func(e *Engine) int { return e.Sync(context.Background()) },
			func(e *Engine) int { return e.Apply(context.Background()) },
		} {
			e, s := b.engine(true)
			code := run(e)
			e.Close()
			if code != ExitErr || !strings.Contains(s.text(), "请先修正意图配置") {
				t.Fatalf("%s: want exit 1 fail-closed, got %d\n%s", name, code, s.text())
			}
		}
		if b.effects() != before || strings.Join(b.gens(), ",") != strings.Join(gens, ",") {
			t.Fatalf("%s: invalid intent must leave zero writes", name)
		}
		if _, err := os.Stat(compiler.StagingDir(b.staging)); err == nil {
			t.Fatalf("%s: no v4 staging may be created", name)
		}
	}
}

func (b *box) gens() []string {
	ents, _ := os.ReadDir(filepath.Join(b.staging, "generations"))
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func TestV4ApplyStaleGenerationRejectedAfterLockZeroSideEffects(t *testing.T) {
	b := newV4Box(t)
	writeV4(t, b.etc, v4Doc(true), 1)
	gen := b.sync(t)
	cases := map[string]func(){
		"wrong_id": func() {},
		"intent_changed": func() {
			writeV4(t, b.etc, v4Doc(false), 2)
		},
	}
	for name, mutate := range cases {
		mutate()
		before := b.effects()
		e, s := b.engine(true)
		e.GenerationID = gen
		if name == "wrong_id" {
			e.GenerationID = "g4-20000101T000000Z-00000000"
		}
		code := e.Apply(context.Background())
		e.Close()
		if code != ExitErr || !e.Stale || !strings.Contains(s.text(), "E_STALE: stale_generation") {
			t.Fatalf("%s: want E_STALE exit 1, got %d stale=%v\n%s", name, code, e.Stale, s.text())
		}
		if b.effects() != before {
			t.Fatalf("%s: E_STALE must leave zero side effects", name)
		}
	}
}

func TestV4ApplyCommitsUCIDerivationNoFirewall(t *testing.T) {
	b := newV4Box(t)
	writeV4(t, b.etc, v4Doc(false), 1)
	gen := b.sync(t)
	e, s := b.engine(true)
	e.GenerationID = gen
	if code := e.Apply(context.Background()); code != 0 {
		t.Fatalf("v4 apply: %d\n%s", code, s.text())
	}
	e.Close()
	log, _ := os.ReadFile(b.uciLog)
	ul := string(log)
	for _, want := range []string{"set openclash.config.config_path=" + b.v4Target(), "set openclash.config.ipv6_enable=0", "set openclash.config.ipv6_dns=0", "set openclash.config.enable_respect_rules=0", "commit openclash"} {
		if !strings.Contains(ul, want) {
			t.Fatalf("missing uci %q:\n%s", want, ul)
		}
	}
	sets := strings.Count(ul, "set openclash.config.")
	if sets != compilerManagedSets() {
		t.Fatalf("managed key set changed: %d sets", sets)
	}
	for _, bad := range []string{"firewall", "network"} {
		if strings.Contains(ul, bad) {
			t.Fatalf("uci must never touch %s:\n%s", bad, ul)
		}
	}
	if a, err := compiler.Applied(compiler.StagingDir(b.staging)); err != nil || a.GenerationID != gen {
		t.Fatalf("applied record: %v", err)
	}
	if !isFile(b.v4Target()) {
		t.Fatal("v4 config not promoted")
	}
}

// compilerManagedSets is config_path + the 24 switches (A10: unchanged).
func compilerManagedSets() int { return UCIManagedKeyCount() }

// v2.0.0: a router without intent.json is unmanaged; sync and apply refuse
// with exit 1 and zero side effects (apply with a generation is E_STALE).
func TestUnmanagedRefusesSyncAndApplyZeroWrites(t *testing.T) {
	b := newV4Box(t)
	before := b.effects()
	for _, gen := range []string{"", "g4-20000101T000000Z-00000000"} {
		for name, run := range map[string]func(*Engine) int{
			"sync":  func(e *Engine) int { return e.Sync(context.Background()) },
			"apply": func(e *Engine) int { return e.Apply(context.Background()) },
		} {
			e, s := b.engine(true)
			e.GenerationID = gen
			code := run(e)
			e.Close()
			if code != ExitErr || !strings.Contains(s.text(), "尚未由 HomeNet 管理") {
				t.Fatalf("%s gen=%q: want exit 1 unmanaged refusal, got %d\n%s", name, gen, code, s.text())
			}
			if name == "apply" && e.Stale != (gen != "") {
				t.Fatalf("apply gen=%q stale=%v", gen, e.Stale)
			}
		}
	}
	if b.effects() != before {
		t.Fatal("zero side effects expected")
	}
	if _, err := os.Stat(compiler.StagingDir(b.staging)); err == nil {
		t.Fatal("no staging may be created for an unmanaged router")
	}
}
