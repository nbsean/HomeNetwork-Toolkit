// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"strings"
	"testing"
)

// v1.6.0 cold-start fix: a subscription download must never go through the
// rule set. Without `proxy: DIRECT` the core dials the subscription host
// by the rules (MATCH -> NO-MATCH -> Proxies); with a self-hosted landing pool
// first in Proxies and no airport nodes yet, the fetch goes through a relay
// whose dialer is the empty airport front: 0 nodes at the first start
// (rehearsed on the test router). Every v4 subscription provider is
// fetched DIRECT, and the checker refuses a provider without it.

func TestSubscriptionProvidersFetchDirect(t *testing.T) {
	text := string(mustCompile(t, mustV4(t, fixtureDoc())).text)
	n := strings.Count(text, "\n  "+providerPrefix)
	if n == 0 {
		t.Fatal("no providers in the fixture")
	}
	if got := strings.Count(text, "\n    proxy: DIRECT\n"); got != n {
		t.Fatalf("providers=%d with proxy DIRECT=%d", n, got)
	}
}

func TestProviderWithoutDirectFetchRefused(t *testing.T) {
	m := newModel()
	m.providers[providerPrefix+"a"] = provider{exclude: selfExclude, lazy: true}
	c := &checker{m: m, seen: map[string]bool{}}
	c.providers()
	found := false
	for _, f := range c.out {
		found = found || f.Code == "provider_direct"
	}
	if !found {
		t.Fatalf("provider without proxy DIRECT accepted: %v", c.out)
	}
}
