//go:build linux

package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// R-1 PR-DNS (R2, R6) in the transaction. Synthetic values only.

// R2: v4 writes enable_respect_rules=0, v3 keeps 1, 25 managed keys.
func TestUCIValueRespectRulesV4OffV3On(t *testing.T) {
	e := &Engine{}
	if got := e.uciValue("enable_respect_rules", "1"); got != "1" {
		t.Fatalf("v3 enable_respect_rules = %q, want 1", got)
	}
	e.v4 = &v4State{target: "/tmp/x"}
	if got := e.uciValue("enable_respect_rules", "1"); got != "0" {
		t.Fatalf("v4 enable_respect_rules = %q, want 0", got)
	}
	if UCIManagedKeyCount() != 25 {
		t.Fatalf("managed key count %d, want 25", UCIManagedKeyCount())
	}
}

// v4 sync + apply end to end: the init stub writes the run copy with the
// edits OpenClash makes (listen, use-hosts, fake-ip-filter, an appended
// proxy-server-nameserver entry) -> APPLIED; a run copy whose
// respect-rules or nameserver-policy changed -> runtime_drift@dns, restored.
func TestV4ApplyDNSDriftGate(t *testing.T) {
	sedOK := `sed -e 's/^  listen: 127.0.0.1:7874$/  listen: 0.0.0.0:7874\n  use-hosts: true/' ` +
		`-e 's/^    - "\*\.lan"$/    - "*.lan"\n    - "+.oc.invalid"/' ` +
		`-e 's/^  proxy-server-nameserver:$/  proxy-server-nameserver:\n    - "https:\/\/1.1.1.1\/dns-query#Proxies"/'`
	for _, c := range []struct {
		name, sed string
		want      int
		drift     bool
	}{
		{"openclash edits", sedOK, ExitOK, false},
		{"respect-rules flipped", sedOK + ` -e 's/^  respect-rules: false$/  respect-rules: true/'`, ExitRestored, true},
		{"policy rebound", sedOK + ` -e 's/dns-query#🤖 AI专用"$/dns-query#Proxies"/'`, ExitRestored, true},
	} {
		b := newV4Box(t)
		writeV4(t, b.etc, v4Doc(false), 1)
		gen := b.sync(t)
		staged, _ := os.ReadFile(filepath.Join(compiler.StagingDir(b.staging), "generations", gen, compiler.ConfigName))
		if !strings.Contains(string(staged), "  respect-rules: false\n") || !strings.Contains(string(staged), `path: "./proxy_provider/sub_a.yaml"`) {
			t.Fatalf("%s: staged config lacks the PR-DNS shape", c.name)
		}
		runCopy := filepath.Join(b.oc, compiler.ConfigName)
		b.setInit("[ \"$1\" = start ] && [ -f '" + b.v4Target() + "' ] && " + c.sed + " '" + b.v4Target() + "' > '" + runCopy + "'\nexit 0")
		e, s := b.engine(true)
		e.GenerationID = gen
		e.Env.RuntimeActiveCfg, e.Env.RuntimeCoreSmart = runCopy, "0"
		e.Verify = nil // real v4VerifyPolicy
		e.Probe = func(ctx context.Context, cfg string) (runtime.CoreIdentity, bool) {
			id, tok := runtime.Locate(ctx, e.ProbeEnv(true).Locate, true, "")
			return id, tok == ""
		}
		code := e.Apply(context.Background())
		e.Close()
		if code != c.want {
			t.Fatalf("%s: want %d, got %d\n%s", c.name, c.want, code, s.text())
		}
		if got := strings.Contains(s.text(), "runtime_drift@dns"); got != c.drift {
			t.Fatalf("%s: drift log %v\n%s", c.name, got, s.text())
		}
		run, _ := os.ReadFile(runCopy)
		if !c.drift && (!strings.Contains(string(run), "use-hosts: true") || !strings.Contains(string(run), "+.oc.invalid")) {
			t.Fatalf("%s: stub edits not applied", c.name)
		}
		ul, _ := os.ReadFile(b.uciLog)
		if !strings.Contains(string(ul), "set openclash.config.enable_respect_rules=0") || strings.Count(string(ul), "set openclash.config.") < UCIManagedKeyCount() {
			t.Fatalf("%s: v4 uci must set enable_respect_rules=0:\n%s", c.name, ul)
		}
	}
}
