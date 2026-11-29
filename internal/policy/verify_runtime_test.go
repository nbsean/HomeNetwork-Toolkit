package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const verifyBase = `ipv6: false
dns:
  enable: true
  ipv6: false
  prefer-h3: false
  respect-rules: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - tls://223.5.5.5
  proxy-server-nameserver:
    - https://dns.alidns.com/dns-query
  nameserver:
    - https://dns.alidns.com/dns-query
  nameserver-policy: {}
  fake-ip-filter:
    - "*.lan"
profile:
  store-fake-ip: false
proxies:
  - name: node1
    type: ss
    server: 203.0.113.10
    port: 443
rule-providers:
  high_risk_custom:
    type: http
    behavior: classical
    path: ./rule_provider/high_risk_custom.yaml
rules:
  - RULE-SET,high_risk_custom,DIRECT
  - MATCH,DIRECT
proxy-groups:
  - name: ProxyDNS
    type: fallback
    proxies:
      - node1
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: false
  skip-domain:
    - "Mijia Cloud"
mixed-port: 7890
bind-address: 127.0.0.1
external-controller: 127.0.0.1:9090
secret: supersecret123
authentication:
  - "user:pass"
`

func writeVerifyPair(t *testing.T, ren, run string, dup bool) ([]string, string) {
	t.Helper()
	dir := t.TempDir()
	renPath := filepath.Join(dir, "rendered.yaml")
	runPath := filepath.Join(dir, "runtime.yaml")
	if err := os.WriteFile(renPath, []byte(ren), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runPath, []byte(run), 0o600); err != nil {
		t.Fatal(err)
	}
	if dup {
		runPath = filepath.Join(dir, "runtime-dup.yaml")
		if err := os.WriteFile(runPath, []byte(run+"dns:\n  enable: true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{renPath, runPath, dir, dir, "", "0", "0", "0", "mrs"}
	return args, dir
}

func TestVerifyRuntimePolicyClean(t *testing.T) {
	args, _ := writeVerifyPair(t, verifyBase, verifyBase, false)
	res := cmdVerifyRuntimePolicy(args)
	if res.Code != 0 || res.ErrText != "" || res.OutText != "" {
		t.Fatalf("clean config must be silent: (%d, %q, %q)", res.Code, res.OutText, res.ErrText)
	}
}

func TestVerifyRuntimePolicyDrifts(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(string) string
		wantSub string
	}{
		{"ipv6", func(s string) string { return strings.Replace(s, "ipv6: false", "ipv6: true", 1) }, "ipv6"},
		{"dns.enable", func(s string) string { return strings.Replace(s, "  enable: true", "  enable: false", 1) }, "dns.enable"},
		{"dns.respect-rules", func(s string) string { return strings.Replace(s, "  respect-rules: true", "  respect-rules: false", 1) }, "dns.respect-rules"},
		{"mixed-port", func(s string) string { return strings.Replace(s, "mixed-port: 7890", "mixed-port: 0", 1) }, "mixed-port"},
		{"external-controller", func(s string) string {
			return strings.Replace(s, "external-controller: 127.0.0.1:9090", "external-controller: 127.0.0.1:70000", 1)
		}, "external-controller.port"},
		{"secret", func(s string) string {
			s = strings.Replace(s, "external-controller: 127.0.0.1:9090", "external-controller: 0.0.0.0:9090", 1)
			return strings.Replace(s, "secret: supersecret123", "secret: short", 1)
		}, "secret"},
		{"sniffer", func(s string) string {
			return strings.Replace(s, "  override-destination: false", "  override-destination: true", 1)
		}, "sniffer.override-destination"},
		{"fake-ip-unauthorized", func(s string) string {
			return strings.Replace(s, `    - "*.lan"`, "    - \"*.lan\"\n    - evil.example", 1)
		}, "dns.fake-ip-filter.unauthorized"},
		{"rules-order", func(s string) string {
			return strings.Replace(s, "  - RULE-SET,high_risk_custom,DIRECT\n  - MATCH,DIRECT", "  - MATCH,DIRECT", 1)
		}, "rules.order_or_preemption"},
		{"proxy-groups-missing", func(s string) string {
			return strings.Replace(s, "  - name: ProxyDNS\n    type: fallback", "  - name: Other\n    type: fallback", 1)
		}, "proxy-groups.missing"},
		{"authentication", func(s string) string {
			return strings.Replace(s, "  - \"user:pass\"", "  - \"nocolon\"", 1)
		}, "authentication"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := tc.mutate(verifyBase)
			args, _ := writeVerifyPair(t, verifyBase, bad, false)
			res := cmdVerifyRuntimePolicy(args)
			if res.Code != 1 || !strings.Contains(res.ErrText, "RUNTIME_POLICY_DRIFT") || !strings.Contains(res.ErrText, tc.wantSub) {
				t.Fatalf("got (%d, %q), want drift containing %q", res.Code, res.ErrText, tc.wantSub)
			}
		})
	}
}

func TestVerifyRuntimePolicyFailsClosed(t *testing.T) {
	t.Run("duplicate-key", func(t *testing.T) {
		args, _ := writeVerifyPair(t, verifyBase, verifyBase, true)
		res := cmdVerifyRuntimePolicy(args)
		if res.Code != 1 || !strings.Contains(res.ErrText, "duplicate_key:dns") {
			t.Fatalf("got (%d, %q)", res.Code, res.ErrText)
		}
	})
	t.Run("yaml-parse-error", func(t *testing.T) {
		args, _ := writeVerifyPair(t, verifyBase, "a:\n\tb: 1\n", false)
		res := cmdVerifyRuntimePolicy(args)
		if res.Code != 1 || !strings.Contains(res.ErrText, "yaml_parse_error") {
			t.Fatalf("got (%d, %q)", res.Code, res.ErrText)
		}
	})
	t.Run("yaml-root-invalid", func(t *testing.T) {
		args, _ := writeVerifyPair(t, verifyBase, "- just\n- a list\n", false)
		res := cmdVerifyRuntimePolicy(args)
		if res.Code != 1 || !strings.Contains(res.ErrText, "yaml_root_invalid") {
			t.Fatalf("got (%d, %q)", res.Code, res.ErrText)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		dir := t.TempDir()
		args := []string{filepath.Join(dir, "nope.yaml"), filepath.Join(dir, "nope2.yaml"), dir, dir, "", "0", "0", "0", "mrs"}
		res := cmdVerifyRuntimePolicy(args)
		if res.Code != 1 || !strings.Contains(res.ErrText, "runtime_config_unreadable") {
			t.Fatalf("got (%d, %q)", res.Code, res.ErrText)
		}
	})
	t.Run("identity-changed", func(t *testing.T) {
		args, _ := writeVerifyPair(t, verifyBase, verifyBase, false)
		args = append(args, "123", "456", filepath.Join(filepath.Dir(args[0]), "other.yaml"))
		res := cmdVerifyRuntimePolicy(args)
		if res.Code != 1 || !strings.Contains(res.ErrText, "runtime_core_identity_changed") {
			t.Fatalf("got (%d, %q)", res.Code, res.ErrText)
		}
	})
	t.Run("bad-arity", func(t *testing.T) {
		if res := cmdVerifyRuntimePolicy([]string{"a"}); res.Code != 1 {
			t.Fatalf("bad arity must fail: %d", res.Code)
		}
	})
}

func TestVerifyRuntimePolicyBoundedYAML(t *testing.T) {
	t.Run("oversize-runtime-config", func(t *testing.T) {
		args, _ := writeVerifyPair(t, verifyBase, verifyBase+strings.Repeat("x: 1\n", (4<<20)/5+10), false)
		res := cmdVerifyRuntimePolicy(args)
		if res.Code != 1 || !strings.Contains(res.ErrText, "RUNTIME_POLICY_DRIFT") || !strings.Contains(res.ErrText, "yaml_parse_error") {
			t.Fatalf("oversize config must fail closed: (%d, %q)", res.Code, res.ErrText)
		}
	})
	t.Run("alias-bomb-runtime-config", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("base: &a\n  k: 1\nlist:\n")
		for i := 0; i < 65; i++ {
			b.WriteString("  - *a\n")
		}
		args, _ := writeVerifyPair(t, verifyBase, b.String(), false)
		res := cmdVerifyRuntimePolicy(args)
		if res.Code != 1 || !strings.Contains(res.ErrText, "yaml_parse_error") {
			t.Fatalf("alias bomb must fail closed: (%d, %q)", res.Code, res.ErrText)
		}
	})
}
