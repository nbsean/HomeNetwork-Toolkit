// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"strings"
	"testing"
)

// v2.1.1: every built-in rule set is fetched from the jsDelivr mirror (reachable
// without a proxy), never from the GitHub raw host; custom sets keep their URL.
func TestBuiltinRuleSetsUseMirror(t *testing.T) {
	text := string(mustCompile(t, mustV4(t, fixtureDoc())).text)
	if strings.Contains(text, "raw.githubusercontent.com") {
		t.Fatal("built-in rule set still on the GitHub raw host")
	}
	if n := strings.Count(text, `url: "`+ruleProviderBase); n != len(ruleProviders) {
		t.Fatalf("mirror urls %d, built-in providers %d", n, len(ruleProviders))
	}
	if !strings.HasPrefix(ruleProviderBase, "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/") {
		t.Fatal(ruleProviderBase)
	}
}
