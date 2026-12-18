// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/txn"
)

// Exercise the real RPC -> detached runner -> controller path. Only the
// external programs are stubs. The trace records operation names, never
// request headers, the URL or the selected member.
func TestProbeTaskScopes(t *testing.T) {
	const curl = `#!/bin/sh
for url do :; done
case "$url" in
  */version) op=controller; reply='{}' ;;
  */proxies/Proxies) op=smart; reply='{"type":"Smart","now":"Smart dynamic","all":["hidden-node"]}' ;;
  */proxies/Other) op=other; reply='{"type":"Fallback","now":"hidden-node","all":["hidden-node"]}' ;;
  */proxies/Proxies/delay\?*) op=smart-delay; reply='{"delay":13}' ;;
  */proxies/hidden-node/delay\?*) op=other-delay; reply='{"delay":0}' ;;
  */proxies/US-Self-Direct-A/delay\?*) op=direct; reply='{"delay":12}' ;;
  */providers/proxies) op=subs; reply=$PROVIDERS ;;
  */proxies/*) op=missing; code=404; reply='{}' ;;
  https://*) op=egress; code=$EGRESS; reply='' ;;
  *) op=unknown; code=500; reply='' ;;
esac
echo "$op" >> "$TRACE"
printf '%s\n%s' "$reply" "${code:-200}"
`
	for _, tc := range []struct {
		name, params, egress, want, trace, line string
	}{
		{"only Smart despite bad egress", `{"groups":["Proxies","Proxies"]}`, "503", "PROBE_OK",
			"controller smart smart-delay", "PASS active Proxies (Smart)"},
		{"one selected fails despite good egress", `{"groups":"Proxies,Other"}`, "204", "PROBE_FAILED",
			"controller smart smart-delay other other-delay", "FAIL active Other (selected)"},
		{"explicit disappeared", `{"groups":"Proxies,Missing"}`, "204", "PROBE_FAILED",
			"controller smart smart-delay missing", "FAIL active Missing (unconfirmed)"},
		{"active optional missing", `{"scope":"active"}`, "503", "PROBE_OK",
			"controller smart smart-delay missing missing", "NOT_RUN active"},
		{"all self-hosted", `{"scope":"all"}`, "204", "PROBE_OK",
			"controller egress dns subs direct", "NOT_RUN subscription-providers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newRPCBox(t)
			oc := filepath.Join(b.root, "oc")
			if err := os.MkdirAll(oc, 0o700); err != nil {
				t.Fatal(err)
			}
			cfg := "external-controller: 127.0.0.1:9090\nmixed-port: 7890\nsecret: hidden-secret\n" +
				"proxies:\n  - name: US-Self-Direct-A\n"
			if tc.params == `{"scope":"all"}` {
				cfg += "proxy-providers: {}\n"
				b.env = append(b.env, `PROVIDERS={"providers":{}}`)
			} else {
				cfg += "proxy-providers:\n  sub_a: {}\n"
				b.env = append(b.env, `PROVIDERS={"providers":{"sub_a":{"proxies":[1]}}}`)
			}
			if err := os.WriteFile(filepath.Join(oc, "active.yaml"), []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			for bin, stub := range map[string]string{
				"curl": curl, "pgrep": "#!/bin/sh\nexit 0\n", "nslookup": "#!/bin/sh\necho dns >> \"$TRACE\"\n",
			} {
				if err := os.WriteFile(filepath.Join(b.root, bin), []byte(stub), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			trace := filepath.Join(b.root, "trace")
			b.env = append(b.env, "PATH="+b.root, "RUNTIME_ACTIVE_CFG=active.yaml", "PROBE_ATTEMPTS=3",
				"PROBE_CURL_BIN="+filepath.Join(b.root, "curl"), "HOMENET_ETC="+filepath.Join(b.root, "etc"),
				"HOMENET_ENVCHECK_CACHE="+filepath.Join(b.root, "cache", "env.json"), "TRACE="+trace, "EGRESS="+tc.egress)
			start, _ := b.startOK("task_start_probe", tc.params)
			m := b.waitFinal(start["task_id"].(string))
			got, err := os.ReadFile(trace)
			log := fmt.Sprint(m["log_tail"])
			if err != nil || m["result_code"] != tc.want || strings.Join(strings.Fields(string(got)), " ") != tc.trace ||
				!strings.Contains(log, tc.line) || strings.Contains(log, "hidden-") || strings.Contains(log, "Smart dynamic") {
				t.Fatalf("result=%v operations=%q expected log line present=%t err=%v", m["result_code"], got, strings.Contains(log, tc.line), err)
			}
		})
	}
}

func TestTaskKeepsSourceIssueWithoutNetworkDetails(t *testing.T) {
	const issue = "规则缓存补回未确认"
	action := engineAction(func(_ context.Context, e *txn.Engine) int {
		e.SourceIssue = issue
		return txn.ExitErr
	})
	if got := action(context.Background(), io.Discard); got.Data["source_issue"] != issue {
		t.Fatal("lost source issue")
	}
}

func TestAppliedWithWarning(t *testing.T) {
	for _, issue := range []string{"write", "marker", "cleanup"} {
		action := engineAction(func(_ context.Context, e *txn.Engine) int {
			e.PersistenceIssue = issue
			return txn.ExitOK
		})
		got := action(context.Background(), io.Discard)
		if got.Data["persistence_issue"] != issue || got.ResultCode != "APPLIED_WITH_WARNING" {
			t.Fatalf("missing %s result", issue)
		}
	}
}

func TestTaskRollbackWarnings(t *testing.T) {
	for _, tc := range []struct {
		gen, issue, persistence string
		code                    int
		want                    string
	}{
		{"gen", "snapshot", "", txn.ExitOK, "APPLIED_WITH_WARNING"},
		{"gen", "cleanup", "marker", txn.ExitOK, "APPLIED_WITH_WARNING"},
		{"gen", "cleanup", "", txn.ExitRestored, "APPLY_FAILED_RESTORED"},
		{"", "cleanup", "", txn.ExitOK, "ROLLBACK_WITH_WARNING"},
	} {
		got := engineAction(func(_ context.Context, e *txn.Engine) int {
			e.GenerationOut, e.RollbackIssue, e.PersistenceIssue = tc.gen, tc.issue, tc.persistence
			return tc.code
		})(context.Background(), io.Discard)
		if got.Data["rollback_issue"] != tc.issue || got.ResultCode != tc.want || got.ExitCode != tc.code ||
			tc.persistence != "" && got.Data["persistence_issue"] != tc.persistence {
			t.Fatalf("%+v: %+v", tc, got)
		}
	}
}
