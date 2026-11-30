//go:build linux

package txn

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// FW3 end to end: the openclash init stub mimics OpenClash Smart
// (auto_smart_switch=1) and writes the run copy <OpenClashDir>/HomeNet-v4.yaml
// with every url-test group retyped to smart; the real v4VerifyPolicy
// locates it and runs compiler.VerifyRuntime with the smart gate from
// RUNTIME_CORE_SMART (the v3 smartAllowed override). Synthetic values only.
func TestV4ApplySmartRewriteGate(t *testing.T) {
	for _, c := range []struct {
		smart string
		want  int
	}{{"1", ExitOK}, {"0", ExitRestored}} {
		b := newV4Box(t)
		writeV4(t, b.etc, v4Doc(false), 1)
		gen := b.sync(t)
		runCopy := filepath.Join(b.oc, compiler.ConfigName)
		b.setInit("[ \"$1\" = start ] && [ -f '" + b.v4Target() + "' ] && sed 's/^    type: url-test$/    type: smart/' '" +
			b.v4Target() + "' > '" + runCopy + "'\nexit 0")
		e, s := b.engine(true)
		e.GenerationID = gen
		e.Env.RuntimeActiveCfg, e.Env.RuntimeCoreSmart = runCopy, c.smart
		e.Verify = nil // real v4VerifyPolicy
		e.Probe = func(ctx context.Context, cfg string) (runtime.CoreIdentity, bool) {
			id, tok := runtime.Locate(ctx, e.ProbeEnv(true).Locate, true, "")
			return id, tok == ""
		}
		code := e.Apply(context.Background())
		e.Close()
		if code != c.want {
			t.Fatalf("smart=%s: want %d, got %d\n%s", c.smart, c.want, code, s.text())
		}
		drift := strings.Contains(s.text(), "runtime_drift@proxy-groups")
		if drift != (c.smart == "0") {
			t.Fatalf("smart=%s: drift log %v\n%s", c.smart, drift, s.text())
		}
	}
}
