package runtime

import (
	"context"
	"strings"
	"testing"
)

// B2: a pure self-hosted v4 intent has no sub_* provider; the probe logs
// NOT_RUN instead of failing on 0 subscription nodes.
func TestProbeV4SelfHostedSkipsSubscriptionProviders(t *testing.T) {
	for _, noSubs := range []bool{false, true} {
		f := newProbeFixture(t, loopbackCfg)
		f.env.V4, f.env.NoSubs = true, noSubs
		f.run.h["curl"] = func(args []string, stdin string) (string, int) {
			if strings.HasSuffix(lastURL(args), "/providers/proxies") {
				return `{"providers":{"default":{"proxies":[]}}}` + "\n200", 0
			}
			return healthyCurl(args, stdin)
		}
		_, ok := f.env.ProbeOnce(context.Background(), "")
		skipped := f.sink.has("[homenet] NOT_RUN subscription-providers: 意图未定义订阅（纯自建）")
		failed := f.sink.has("[homenet][WARN] FAIL subscription-providers (providers=0, total=0)：订阅节点数为 0")
		if ok != noSubs || skipped != noSubs || failed == noSubs {
			t.Fatalf("noSubs=%v ok=%v\n%s", noSubs, ok, strings.Join(f.sink.lines, "\n"))
		}
	}
}
