// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"strings"
	"testing"
)

// v2.1.0: a relay node with via {region} dials the cross-subscription
// <R>-主备 fallback (both subscriptions' region groups, kept by pruning);
// with one subscription it dials that subscription's region group. Every
// download the core makes itself goes through the download group
// (fallback [Proxies, DIRECT]) via the inner rule right after rule 0.
func TestViaRegionFailoverAndDownloadGroup(t *testing.T) {
	d := fixtureDoc()
	d["self_nodes"].([]any)[1].(map[string]any)["via"] = map[string]any{"region": "HK"}
	text := string(mustCompile(t, mustV4(t, d)).text)
	if !strings.Contains(text, "dialer-proxy: \"🇭🇰 HK-主备\"") {
		t.Fatal("region relay does not dial HK-主备")
	}
	i := strings.Index(text, "- name: \"🇭🇰 HK-主备\"")
	if i < 0 || !strings.Contains(text[i:i+200], "type: fallback") || !strings.Contains(text[i:i+200], "\"🇭🇰 HK-a\"") || !strings.Contains(text[i:i+200], "\"🇭🇰 HK-b\"") {
		t.Fatalf("HK-主备 shape: %q", text[max(i, 0):max(i, 0)+200])
	}
	rules := text[strings.Index(text, "\nrules:\n"):]
	if !strings.HasPrefix(rules, "\nrules:\n  - \"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\"\n  - \"IN-TYPE,INNER,"+gDownload+"\"\n") {
		t.Fatalf("rule head: %q", rules[:200])
	}
	g := strings.Index(text, "- name: \""+gDownload+"\"")
	if g < 0 || !strings.Contains(text[g:g+160], "type: fallback\n    proxies:\n      - \"Proxies\"\n      - \"DIRECT\"") {
		t.Fatal("download group shape")
	}

	one := fixtureDoc()
	one["airports"] = one["airports"].([]any)[:1]
	one["self_nodes"].([]any)[1].(map[string]any)["via"] = map[string]any{"region": "HK"}
	text = string(mustCompile(t, mustV4(t, one)).text)
	if !strings.Contains(text, "dialer-proxy: \"🇭🇰 HK-a\"") || strings.Contains(text, "HK-主备") {
		t.Fatal("single subscription region relay")
	}
}
