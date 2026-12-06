package runtime

import (
	"context"
	"strings"
	"testing"
)

// FW2 F3: readyOnce counts the sub_* providers only.
func TestReadyOnceSubProviders(t *testing.T) {
	for _, tc := range []struct {
		name, body   string
		want, noSubs bool
	}{
		{"sub nodes", `{"providers":{"sub_a":{"proxies":[1,2]},"default":{"proxies":[]}}}`, true, false},
		{"sub empty", `{"providers":{"sub_a":{"proxies":[]},"other":{"proxies":[1]}}}`, false, false},
		{"no sub", `{"providers":{"default":{"proxies":[1]}}}`, false, false},
		// B2: a pure self-hosted intent has no sub_* provider to wait for.
		{"self-hosted", `{"providers":{"default":{"proxies":[]}}}`, true, true},
	} {
		f := newProbeFixture(t, loopbackCfg)
		body := tc.body
		f.run.h["curl"] = func(args []string, stdin string) (string, int) {
			if strings.HasSuffix(lastURL(args), "/providers/proxies") {
				return body + "\n200", 0
			}
			return healthyCurl(args, stdin)
		}
		f.env.NoSubs = tc.noSubs
		r := &probeRun{p: f.env, ctx: context.Background()}
		if !r.curlQuiet() {
			t.Fatal("curl stub")
		}
		if got := r.readyOnce(""); got != tc.want {
			t.Errorf("%s: readyOnce=%v want %v", tc.name, got, tc.want)
		}
	}
}
