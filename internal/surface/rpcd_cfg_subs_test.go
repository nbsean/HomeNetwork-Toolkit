// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// v2.1.3 sub_status: counts / times / subscription numbers only; a dead
// controller is reported as unavailable, never as an empty healthy list.
func TestSubStatusOutput(t *testing.T) {
	old := subCtlGet
	defer func() { subCtlGet = old }()
	subCtlGet = func(_ context.Context, path string) string {
		if path != "/providers/proxies" {
			t.Fatalf("path %s", path)
		}
		return `{"providers":{"sub_alpha":{"updatedAt":"2026-12-06T14:02:15Z","subscriptionInfo":{"Upload":1,"Download":2,"Total":3,"Expire":4},` +
			`"proxies":[{"name":"secret-node","alive":true,"server":"198.51.100.7"}]}}}` + "\n200"
	}
	res := runSubStatus(nil)
	b, _ := json.Marshal(res)
	if res["available"] != true || !strings.Contains(string(b), `"id":"alpha"`) || !strings.Contains(string(b), `"nodes":1`) {
		t.Fatalf("res %s", b)
	}
	for _, bad := range []string{"secret-node", "198.51.100.7"} {
		if strings.Contains(string(b), bad) {
			t.Fatalf("leaked %q", bad)
		}
	}
	if _, ok := guardMethod("sub_status", res); !ok {
		t.Fatalf("output guard refused the result: %s", b)
	}
	subCtlGet = func(context.Context, string) string { return "" }
	res = runSubStatus(nil)
	if res["available"] != false || res["reason"] != "controller_unreachable" {
		t.Fatalf("dead controller: %v", res)
	}
}
