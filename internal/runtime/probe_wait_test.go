package runtime

import (
	"context"
	"strings"
	"testing"
)

// FW2 F3: readyOnce counts sub_* providers in v4 and airport_* in v3.
func TestReadyOnceV4SubProvidersAndV3Unchanged(t *testing.T) {
	for _, tc := range []struct {
		name, body       string
		v4, want, noSubs bool
	}{
		{"v4 sub nodes", `{"providers":{"sub_a":{"proxies":[1,2]},"default":{"proxies":[]}}}`, true, true, false},
		{"v4 sub empty", `{"providers":{"sub_a":{"proxies":[]},"airport_primary":{"proxies":[1]}}}`, true, false, false},
		{"v4 no sub", `{"providers":{"default":{"proxies":[1]}}}`, true, false, false},
		{"v3 airport nodes", `{"providers":{"airport_primary":{"proxies":[1]}}}`, false, true, false},
		{"v3 ignores sub", `{"providers":{"sub_a":{"proxies":[1,2]}}}`, false, false, false},
		{"v3 airport empty", `{"providers":{"airport_primary":{"proxies":[]}}}`, false, false, false},
		// B2: a pure self-hosted intent has no sub_* provider to wait for.
		{"v4 self-hosted", `{"providers":{"default":{"proxies":[]}}}`, true, true, true},
	} {
		f := newProbeFixture(t, loopbackCfg)
		body := tc.body
		f.run.h["curl"] = func(args []string, stdin string) (string, int) {
			if strings.HasSuffix(lastURL(args), "/providers/proxies") {
				return body + "\n200", 0
			}
			return healthyCurl(args, stdin)
		}
		f.env.V4, f.env.NoSubs = tc.v4, tc.noSubs
		r := &probeRun{p: f.env, ctx: context.Background()}
		if !r.curlQuiet() {
			t.Fatal("curl stub")
		}
		if got := r.readyOnce(""); got != tc.want {
			t.Errorf("%s: readyOnce=%v want %v", tc.name, got, tc.want)
		}
	}
}
