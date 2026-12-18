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
		f.env.NoSubs = noSubs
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

func TestStandaloneSelfHostedNeedsControllerAndRuntimeEvidence(t *testing.T) {
	const none = `{"providers":{"default":{"proxies":[]}}}`
	const empty = "proxy-providers: {}\n"
	for _, tc := range []struct {
		name, cfg, body string
		inApply, pass   bool
	}{
		{"live self-hosted", loopbackCfg + empty, none, false, true},
		{"missing provider section", loopbackCfg, none, false, false},
		{"subscription still configured", loopbackCfg + "proxy-providers:\n  sub_a: {}\n", none, false, false},
		{"no self node", strings.ReplaceAll(loopbackCfg, "Self-", "Other-") + empty, none, false, false},
		{"invalid response", loopbackCfg + empty, none + " {}", false, false},
		{"missing providers", loopbackCfg + empty, "{}", false, false},
		{"invalid type", loopbackCfg + empty, `{"providers":[]}`, false, false},
		{"failed provider", loopbackCfg + empty, `{"providers":{"sub_a":{"proxies":[]}}}`, false, false},
		{"apply requires bound intent", loopbackCfg + empty, none, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProbeFixture(t, tc.cfg)
			f.env.InApply = tc.inApply
			f.run.h["curl"] = func(args []string, stdin string) (string, int) {
				if strings.HasSuffix(lastURL(args), "/providers/proxies") {
					return tc.body + "\n200", 0
				}
				return healthyCurl(args, stdin)
			}
			if _, ok := f.env.ProbeConnectivity(context.Background(), ""); ok != tc.pass {
				t.Fatal("unexpected self-hosted result")
			}
		})
	}
}

func TestApplyNeverRunsOnlySelectedGroups(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	f.env.InApply = true
	f.env.Groups = []string{"Proxies"}
	f.env.Attempts = 2
	f.env.DatapathVerify = true
	checks := 0
	f.run.h["curl"] = func(args []string, stdin string) (string, int) {
		if strings.HasSuffix(lastURL(args), "/connections") {
			checks++
			return "{}\n500", 0
		}
		return healthyCurl(args, stdin)
	}
	if _, ok := f.env.ProbeConnectivity(context.Background(), ""); ok || checks != 2 ||
		!f.sink.has("[homenet] PASS DNS") || !f.sink.has("[homenet] PASS mixed-port/egress") ||
		!f.sink.has("[homenet] PASS relay (US-Self-Relay-LAX)") {
		t.Fatal("apply skipped full validation or retries")
	}
}
