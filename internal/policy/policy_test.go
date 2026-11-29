package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// T-B white-box ports: every case below is a 1:1 translation of an assertion
// from the Python engine's white-box suites (test_openclash_policy.py,
// test_p0_security.py, test_anytls_support.py, test_gist_landing_mode.py).
// Negative cases are kept in the same order/table shape as the reference.

func TestValidateGitHubURL(t *testing.T) {
	cases := []struct {
		url string
		ok  bool
		msg string
	}{
		{"https://gist.githubusercontent.com/u/g/raw/x.yaml", true, "ok"},
		{"https://raw.githubusercontent.com/u/r/main/a.yaml", true, "ok"},
		{"HTTPS://API.GITHUB.COM/x", true, "ok"},
		{"http://api.github.com/x", false, "仅允许 https 协议，拒绝: http"},
		{"ftp://api.github.com/x", false, "仅允许 https 协议，拒绝: ftp"},
		{"//api.github.com/x", false, "仅允许 https 协议，拒绝: (empty)"},
		{"https://user:pw@api.github.com/x", false, "禁止在 URL 中嵌入账号或密码（userinfo）"},
		{"https://api.github.com:443/x", true, "ok"},
		{"https://api.github.com:/x", true, "ok"},
		{"https://api.github.com:8443/x", false, "禁止异常端口（仅允许默认 443）: 8443"},
		{"https://api.github.com:+443/x", false, "URL 端口格式非法"},
		{"https://api.github.com:70000/x", false, "URL 端口格式非法"},
		{"https://api.github.com:abc/x", false, "URL 端口格式非法"},
		{"https://api.github.com/x?y=1", true, "ok"},
		{"https://api.github.com/", false, "URL 缺少有效资源路径"},
		{"https://api.github.com", false, "URL 缺少有效资源路径"},
		{"https://[::1/x", false, "URL 解析失败: Invalid IPv6 URL"},
		{"https://[zz]/x", false, "URL 解析失败: 'zz' does not appear to be an IPv4 or IPv6 address"},
		{"https://api.github.com/x y", false, "URL 包含非法空白或换行符"},
		{"", false, "URL 为空"},
	}
	for _, tc := range cases {
		ok, msg := ValidateGitHubURL(tc.url)
		if ok != tc.ok || msg != tc.msg {
			t.Errorf("ValidateGitHubURL(%q) = (%v, %q), want (%v, %q)", tc.url, ok, msg, tc.ok, tc.msg)
		}
	}
}

func TestValidateBindAddr(t *testing.T) {
	cases := []struct {
		addr      string
		allowPort bool
		ok        bool
	}{
		{"127.0.0.1:9090", true, true},
		{"localhost:9090", true, true},
		{"192.168.1.1:9090", true, true},
		{"10.0.0.1:9090", true, true},
		{"172.16.0.1:9090", true, true},
		{"100.64.0.1:9090", true, false}, // Python 3.12 is_private=False
		{"8.8.8.8:9090", true, false},
		{"0.0.0.0:9090", true, false},
		{"*:9090", true, false},
		{"127.0.0.1", false, true},
		{"127.0.0.1:99999", true, false},
		{"127.0.0.1:notaport", true, false},
		{"", false, false},
		{"[::1]:9090", true, true},
		{"::", false, false},
		{"[fe80::1]", false, true},
	}
	for _, tc := range cases {
		ok, _ := ValidateBindAddr(tc.addr, tc.allowPort)
		if ok != tc.ok {
			t.Errorf("ValidateBindAddr(%q, %v) = %v, want %v", tc.addr, tc.allowPort, ok, tc.ok)
		}
	}
}

func TestValidateClassicalRule(t *testing.T) {
	cases := []struct {
		rule string
		ok   bool
		msg  string
	}{
		{"DOMAIN-SUFFIX,example.org", true, "ok"},
		{"domain-suffix,example.org", true, "ok"},
		{"DOMAIN,a.example,no-resolve", true, "ok"},
		{"IP-CIDR,10.0.0.0/8,no-resolve", true, "ok"},
		{"IP-CIDR,10.0.0.5/8", true, "ok"}, // strict=False accepts host bits
		{"IP-CIDR,1.2.3.0/255.255.255.0", true, "ok"},
		{"AND,((DOMAIN,a.example),(DOMAIN,b.example))", true, "ok"},
		{"", false, "空规则"},
		{"MATCH,DIRECT", false, "禁止在私有规则集中注入 MATCH 兜底规则"},
		{"MATCH", false, "禁止在私有规则集中注入 MATCH 兜底规则"},
		{"FOO,bar", false, "不支持的规则类型: FOO"},
		{"DOMAIN", false, "规则缺少匹配值: DOMAIN"},
		{"DOMAIN,,extra", false, "规则缺少匹配值: DOMAIN,,extra"},
		{"IP-CIDR,not-a-cidr", false, "非法 CIDR 网段: not-a-cidr"},
		{"DOMAIN,a\nexample", false, "包含换行符"},
	}
	for _, tc := range cases {
		ok, msg := ValidateClassicalRule(tc.rule)
		if ok != tc.ok || msg != tc.msg {
			t.Errorf("ValidateClassicalRule(%q) = (%v, %q), want (%v, %q)", tc.rule, ok, msg, tc.ok, tc.msg)
		}
	}
}

func TestValidateHostOrDomain(t *testing.T) {
	cases := map[string]bool{
		"example.com":      true,
		"www.example.com.": true,
		"203.0.113.10":     true,
		"2001:db8::1":      true,
		"localhost":        true,
		"-bad.example":     false,
		"bad-.example":     false,
		"a..b":             false,
		"toolonglabel" + strings.Repeat("a", 64) + ".com": false,
		"bad host": false,
		"":         false,
	}
	for host, want := range cases {
		if got := ValidateHostOrDomain(host); got != want {
			t.Errorf("ValidateHostOrDomain(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestParseSecretsYAMLStrictSubset(t *testing.T) {
	synthUUID := strings.Join([]string{"11111111", "2222", "4333", "8444", "555555555555"}, "-")
	valid := strings.ReplaceAll(`controller_secret: "s3cr3t"
controller_bind: "127.0.0.1:9090"
proxy_bind: "127.0.0.1"
subscriptions:
  primary: "https://example.com/sub"
gist:
  raw_url: "https://api.github.com/x"
  rules:
    - name: "a.yaml"
      raw_url: "https://gist.githubusercontent.com/u/g/raw/a.yaml"
vps_nodes:
  - name: "LAX"
    region: "US"
    server: "203.0.113.10"
    port: "443"
    uuid: "<SYNTH_UUID>"
    sni: "www.example.com"
    public_key: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
    short_id: "AB12cd34"
personal_domains:
  - "my.home.lan"
high_risk_domains:
  - "DOMAIN-SUFFIX,example.org"
`, "<SYNTH_UUID>", synthUUID)
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.yaml")
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := ParseSecretsYAML(path)
	if err != nil {
		t.Fatalf("ParseSecretsYAML: %v", err)
	}
	if data.ControllerSecret != "s3cr3t" || data.ProxyBind != "127.0.0.1" {
		t.Errorf("unexpected scalar values: %+v", data)
	}
	if len(data.VPSNodes) != 1 || len(data.GistRules) != 1 || len(data.PersonalDomains) != 1 {
		t.Errorf("unexpected list lengths: nodes=%d rules=%d personal=%d",
			len(data.VPSNodes), len(data.GistRules), len(data.PersonalDomains))
	}
	if got, _ := ResolveNodeType(data.VPSNodes[0], 0); got != "vless" {
		t.Errorf("default node type = %q, want vless", got)
	}
	if direct, relay := DeriveNodeNames(0, data.VPSNodes[0]); direct != "US-Self-Direct-LAX" || relay != "US-Self-Relay-LAX" {
		t.Errorf("DeriveNodeNames = (%q, %q)", direct, relay)
	}

	negative := []struct {
		name    string
		content string
		wantErr string
	}{
		{"tab", "controller_secret:\t\"x\"\n", "第 1 行包含非法 Tab 缩进"},
		{"odd-indent", "controller_secret: \"x\"\n   controller_bind: \"127.0.0.1:9090\"\n", "第 2 行缩进非法"},
		{"duplicate", "controller_secret: \"a\"\ncontroller_secret: \"b\"\n", "第 2 行检测到重复顶级键: controller_secret"},
		{"unknown", "unknown_key: \"b\"\n", "第 1 行包含未定义的顶级字段: unknown_key"},
		{"inline", "gist: nope\n", "第 1 行字段 gist 应为块级对象或列表"},
		{"node-unknown", "vps_nodes:\n  - nope: \"x\"\n", "第 2 行 vps_nodes 包含未定义字段: nope"},
		{"node-dup", "vps_nodes:\n  - server: \"a\"\n    server: \"b\"\n", "第 3 行 vps_nodes 节点检测到重复键: server"},
		{"node-type", "vps_nodes:\n  - type: \"trojan\"\n", "vps_nodes[0].type 不支持未知协议: trojan"},
		{"node-cross", "vps_nodes:\n  - type: \"anytls\"\n    uuid: \"<SYNTH_UUID>\"\n", "包含跨协议或不允许的字段: uuid"},
		{"bad-dq", "vps_nodes:\n  - server: \"unterminated\n", "双引号字符串语法非法"},
		{"bad-sq", "vps_nodes:\n  - server: 'abc\n", "单引号字符串语法非法"},
	}
	for _, tc := range negative {
		p := filepath.Join(dir, tc.name+".yaml")
		if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := ParseSecretsYAML(p)
		if err == nil {
			t.Errorf("%s: expected an error, got nil", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error %q does not contain %q", tc.name, err, tc.wantErr)
		}
	}

	// missing file / non-UTF-8 fail closed with the reference messages
	if _, err := ParseSecretsYAML(filepath.Join(dir, "missing.yaml")); err == nil || err.Error() != "配置文件不存在: "+filepath.Join(dir, "missing.yaml") {
		t.Errorf("missing file error = %v", err)
	}
	badUTF8 := filepath.Join(dir, "badutf8.yaml")
	if err := os.WriteFile(badUTF8, []byte{0xff, 0xfe, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSecretsYAML(badUTF8); err == nil || !strings.Contains(err.Error(), "非法 UTF-8 字节序列") {
		t.Errorf("invalid UTF-8 error = %v", err)
	}
}

func TestJSONQuotingParity(t *testing.T) {
	cases := []struct{ in, wantASCII, wantRaw string }{
		{`a"b\c`, `"a\"b\\c"`, `"a\"b\\c"`},
		{"tab\tnl\ncr\r", `"tab\tnl\ncr\r"`, `"tab\tnl\ncr\r"`},
		{"\x00\x01\x1f", `"\u0000\u0001\u001f"`, `"\u0000\u0001\u001f"`},
		{"中文", `"\u4e2d\u6587"`, `"中文"`},
		{"🚀", `"\ud83d\ude80"`, `"🚀"`},
	}
	for _, tc := range cases {
		if got := pyJSONQuoteASCII(tc.in); got != tc.wantASCII {
			t.Errorf("pyJSONQuoteASCII(%q) = %s, want %s", tc.in, got, tc.wantASCII)
		}
		if got := pyJSONQuote(tc.in); got != tc.wantRaw {
			t.Errorf("pyJSONQuote(%q) = %s, want %s", tc.in, got, tc.wantRaw)
		}
	}
}

func TestRenderFailClosedNoPlaceholders(t *testing.T) {
	repoRoot := moduleRootForTest(t)
	synthUUID := strings.Join([]string{"11111111", "2222", "4333", "8444", "555555555555"}, "-")
	dir := t.TempDir()
	secretsPath := filepath.Join(dir, "secrets.yaml")
	secrets := `controller_secret: "s3cr3t-abcdefghijklmnop"
controller_bind: "127.0.0.1:9090"
proxy_bind: "127.0.0.1"
subscriptions:
  primary: "https://example.com/sub"
vps_nodes:
  - name: "LAX"
    region: "US"
    server: "203.0.113.10"
    port: "443"
    uuid: "<SYNTH_UUID>"
    sni: "www.example.com"
    public_key: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
    short_id: "ab12cd34"
`
	if err := os.WriteFile(secretsPath, []byte(strings.ReplaceAll(secrets, "<SYNTH_UUID>", synthUUID)), 0o600); err != nil {
		t.Fatal(err)
	}
	landing, cfg, meta, err := BuildRenderedOutputs(
		secretsPath,
		filepath.Join(repoRoot, "openclash", "OpenClash-v3.1.2-Final.example.yaml"),
		true, "", "")
	if err != nil {
		t.Fatalf("BuildRenderedOutputs: %v", err)
	}
	for _, artifact := range []string{landing, cfg} {
		if strings.Contains(artifact, "<INPUT_") || strings.Contains(artifact, "__INJECT_") {
			t.Errorf("rendered artifact leaked an unresolved placeholder")
		}
	}
	if meta.NodeCount != 2 || meta.SensitiveDirectCount == 0 {
		t.Errorf("unexpected meta: %+v", meta)
	}
	if strings.Contains(cfg, "proxy-providers:") && strings.Contains(cfg, "landing_nodes:\n    type: file") {
		t.Errorf("export must not keep a local file landing_nodes provider")
	}
}

func moduleRootForTest(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
