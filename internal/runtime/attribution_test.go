package runtime

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// B2: a failed v4 probe pass logs the live Proxies chain and the sub_*
// node counts from a fake controller (no network); names only.
func TestProbeV4FailureAttribution(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	f.env.V4 = true
	f.run.h["curl"] = func(args []string, stdin string) (string, int) {
		u := lastURL(args)
		switch {
		case strings.HasSuffix(u, "/proxies/Proxies"):
			return `{"name":"Proxies","type":"Fallback","now":"✈️ S-a"}` + "\n200", 0
		case strings.HasSuffix(u, "/proxies/%E2%9C%88%EF%B8%8F%20S-a"):
			return `{"name":"✈️ S-a","type":"URLTest","now":"HK 01"}` + "\n200", 0
		case strings.HasSuffix(u, "/proxies/HK%2001"):
			return `{"name":"HK 01","type":"Vless","now":"HK 01"}` + "\n200", 0
		case strings.HasSuffix(u, "/providers/proxies"):
			return `{"providers":{"sub_b":{"proxies":[1,2]},"sub_a":{"proxies":[],"vehicleType":"HTTP"},"default":{"proxies":[1]}}}` + "\n200", 0
		case strings.HasPrefix(u, "https://"):
			return "\n000", 0 // the egress probe fails (e.g. via a refused provider)
		}
		return healthyCurl(args, stdin)
	}
	var gotChain []string
	var gotProv []any
	f.env.Attrib = func(c []string, p []any) { gotChain, gotProv = c, p } // B4 structured form
	if _, ok := f.env.ProbeOnce(context.Background(), ""); ok {
		t.Fatal("a failed egress must fail the pass")
	}
	if fmt.Sprint(gotChain) != "[Proxies ✈️ S-a HK 01]" ||
		fmt.Sprint(gotProv) != "[map[name:sub_a nodes:0 status:empty] map[name:sub_b nodes:2 status:ok]]" {
		t.Fatalf("attribution data %v %v", gotChain, gotProv)
	}
	want := []string{
		"[homenet][WARN] 失败归因 默认出口: Proxies → ✈️ S-a → HK 01",
		"[homenet][WARN] 失败归因 订阅 sub_a: 节点数=0",
		"[homenet][WARN] 失败归因 订阅 sub_b: 节点数=2",
	}
	at := -1
	for _, w := range want {
		i := indexOf(f.sink.lines, w)
		if i <= at {
			t.Fatalf("missing or out of order %q in\n%s", w, strings.Join(f.sink.lines, "\n"))
		}
		at = i
	}
	for _, l := range f.sink.lines {
		if strings.Contains(l, probeSecret) {
			t.Fatal("secret leaked")
		}
	}
}

// A passing v4 pass and any v3 pass log no attribution; a looping or
// unreachable controller stays bounded.
func TestProbeAttributionQuietAndBounded(t *testing.T) {
	for _, v4 := range []bool{false, true} {
		f := newProbeFixture(t, loopbackCfg)
		f.env.V4 = v4
		if v4 {
			f.run.h["curl"] = func(args []string, stdin string) (string, int) {
				if strings.HasSuffix(lastURL(args), "/providers/proxies") {
					return `{"providers":{"sub_a":{"proxies":[1]}}}` + "\n200", 0
				}
				return healthyCurl(args, stdin)
			}
		} else {
			f.env.Attempts = 1
			f.run.h["curl"] = func(args []string, stdin string) (string, int) {
				if strings.HasPrefix(lastURL(args), "https://") {
					return "\n000", 0
				}
				return healthyCurl(args, stdin)
			}
		}
		f.env.ProbeOnce(context.Background(), "")
		for _, l := range f.sink.lines {
			if strings.Contains(l, "失败归因") {
				t.Fatalf("v4=%v: unexpected %q", v4, l)
			}
		}
	}
	f := newProbeFixture(t, loopbackCfg)
	f.env.V4 = true
	n := 0
	f.run.h["curl"] = func(args []string, stdin string) (string, int) {
		u := lastURL(args)
		if strings.Contains(u, "/proxies/") && !strings.Contains(u, "/providers/") && !strings.Contains(u, "/delay") {
			n++
			return `{"now":"g` + strings.Repeat("x", n) + `"}` + "\n200", 0
		}
		if strings.HasSuffix(u, "/providers/proxies") {
			return `{"providers":{}}` + "\n200", 0
		}
		return healthyCurl(args, stdin)
	}
	f.env.ProbeOnce(context.Background(), "")
	if n != 3 || !f.sink.has("[homenet][WARN] 失败归因 默认出口: Proxies → gx → gxx → gxxx") {
		t.Fatalf("unbounded (%d):\n%s", n, strings.Join(f.sink.lines, "\n"))
	}
}

// B3 (B2 review P2-3): with several attempts only the last failed one logs
// the attribution.
func TestProbeAttributionLastAttemptOnly(t *testing.T) {
	f := newProbeFixture(t, loopbackCfg)
	f.env.V4, f.env.Attempts = true, 3
	f.run.h["curl"] = func(args []string, stdin string) (string, int) {
		u := lastURL(args)
		switch {
		case strings.HasSuffix(u, "/providers/proxies"):
			return `{"providers":{"sub_a":{"proxies":[]}}}` + "\n200", 0
		case strings.HasPrefix(u, "https://"):
			return "\n000", 0
		}
		return healthyCurl(args, stdin)
	}
	if _, ok := f.env.ProbeConnectivity(context.Background(), ""); ok {
		t.Fatal("must fail")
	}
	n, at := 0, -1
	for i, l := range f.sink.lines {
		if strings.Contains(l, "失败归因 订阅 sub_a") {
			n, at = n+1, i
		}
	}
	// B3 review P2-3: the one attribution comes after the [probe 3/3] line.
	if p3 := indexOf(f.sink.lines, "[homenet] [probe 3/3] 执行真实数据面双路探活..."); n != 1 || p3 < 0 || at < p3 {
		t.Fatalf("want one attribution on the last attempt, got %d:\n%s", n, strings.Join(f.sink.lines, "\n"))
	}
}

func indexOf(lines []string, s string) int {
	for i, l := range lines {
		if l == s {
			return i
		}
	}
	return -1
}
