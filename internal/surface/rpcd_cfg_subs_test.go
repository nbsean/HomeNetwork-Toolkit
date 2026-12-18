// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestServicePlanIsReadOnlyAndIndependentOfController(t *testing.T) {
	old := subCtlGet
	defer func() { subCtlGet = old }()
	subCtlGet = func(context.Context, string) string {
		t.Fatal("preview contacted the controller")
		return ""
	}
	spec, ok := lookupCfg("service_rules")
	if !ok || spec.write {
		t.Fatal("service preview must be read-only")
	}
	raw := `{"plan":{"target":"pool:manual","profile":"standard","parent":"google","pools":["manual"],"routes":{"google":"pool:manual","google-gemini":"AI"}}}`
	p, ok := readCfgParams(strings.NewReader(raw), spec.params)
	if !ok {
		t.Fatal("plan input rejected")
	}
	out, ok := guardMethod("service_rules", spec.run(p))
	if !ok || out["take"].(map[string]any)["google-gemini"] != "pool:manual" || out["conflicts"].(map[string]any)["youtube"] != "google" {
		t.Fatal("missing takeover proposal")
	}
	p["plan"].(map[string]any)["unexpected"] = "not-for-output"
	if res := spec.run(p); res["code"] != codeInvalidParam || res["take"] != nil {
		t.Fatal("unexpected field accepted")
	}
}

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

func TestServiceRulesStatus(t *testing.T) {
	old := subCtlGet
	defer func() { subCtlGet = old }()
	subCtlGet = func(_ context.Context, path string) string {
		if path != "/providers/rules" {
			t.Fatal(path)
		}
		return `{"providers":{"openai_domain":{"updatedAt":"2026-12-11T09:00:00+08:00"},"telegram_ip":{"updatedAt":"private-data"},"private-provider":{}}}` + "\n200"
	}
	out, ok := guardMethod("service_rules", runServiceRules(nil))
	if !ok || out["available"] != true {
		t.Fatal("status unavailable")
	}
	b, _ := json.Marshal(out["providers"])
	if string(b) != `{"openai_domain":"2026-12-11T01:00:00Z","telegram_ip":""}` {
		t.Fatal(string(b))
	}
	for _, response := range []string{"", "{}\n200", "null\n200", "invalid\n200", "{}\n403"} {
		subCtlGet = func(context.Context, string) string { return response }
		if runServiceRules(nil)["available"] != false {
			t.Fatal("invalid controller response treated as healthy")
		}
	}
}

func TestSubStatusPartialAndInvalid(t *testing.T) {
	old := subCtlGet
	defer func() { subCtlGet = old }()
	for _, test := range []struct {
		body          string
		good, partial bool
	}{
		{`{"providers":{"sub_ok":{"proxies":[]},"sub_bad":{"proxies":"private-data"}}}`, true, true},
		{`{"providers":{"sub_bad":null}}`, false, true},
		{`{"providers":null}`, false, false},
	} {
		subCtlGet = func(context.Context, string) string { return test.body + "\n200" }
		out := runSubStatus(nil)
		raw, _ := json.Marshal(out)
		if out["available"] != test.good || (!test.good && out["reason"] != "invalid_provider") ||
			strings.Contains(string(raw), "private-data") || strings.Contains(string(raw), `"incomplete":["bad"]`) != test.partial ||
			strings.Contains(string(raw), `"id":"ok"`) != test.good {
			t.Fatal("incorrect partial status or diagnostic")
		}
		if _, ok := guardMethod("sub_status", out); !ok {
			t.Fatal("guard rejected partial status")
		}
	}
}

func TestProviderStatusRequiresFinalHTTP200(t *testing.T) {
	old := subCtlGet
	defer func() { subCtlGet = old }()
	for _, suffix := range []string{"", "200", "\n403", "\n200\n", "\n200\x1e", "\n200\n503"} {
		subCtlGet = func(context.Context, string) string {
			return `{"providers":{}}` + suffix
		}
		if runServiceRules(nil)["available"] != false || runSubStatus(nil)["available"] != false {
			t.Fatalf("accepted provider status suffix %q", suffix)
		}
	}
}
