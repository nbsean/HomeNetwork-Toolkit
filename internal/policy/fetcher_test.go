package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeFetchRejectsBeforeNetwork(t *testing.T) {
	dir := t.TempDir()
	secrets := filepath.Join(dir, "secrets.yaml")
	if err := os.WriteFile(secrets, []byte("controller_secret: \"x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "rules.yaml")

	cases := []struct {
		name string
		url  string
		want string
	}{
		{"http", "http://api.github.com/x", "拒绝拉取不安全 URL: 仅允许 https 协议，拒绝: http"},
		{"userinfo", "https://user:pw@api.github.com/x", "拒绝拉取不安全 URL: 禁止在 URL 中嵌入账号或密码（userinfo）"},
		{"port", "https://api.github.com:8443/x", "拒绝拉取不安全 URL: 禁止异常端口（仅允许默认 443）: 8443"},
		{"host", "https://evil.example.com/x", "拒绝拉取不安全 URL: 域名不在白名单内（拒绝跨域发送 PAT）: evil.example.com"},
	}
	for _, tc := range cases {
		res := cmdSafeFetch(secrets, tc.url, out)
		if res.Code != 1 || !strings.Contains(res.ErrText, tc.want) {
			t.Errorf("%s: got (%d, %q), want stderr containing %q", tc.name, res.Code, res.ErrText, tc.want)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: output file must not be created on rejection", tc.name)
			_ = os.Remove(out)
		}
	}
}

func TestSafeFetchParseAndTokenNegatives(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "rules.yaml")

	// secrets.yaml parse failure takes precedence over any network access.
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("unknown_key: \"x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := cmdSafeFetch(bad, "https://api.github.com/x", out)
	if res.Code != 1 || !strings.Contains(res.ErrText, "secrets.yaml 解析失败: ") {
		t.Fatalf("parse failure result = (%d, %q)", res.Code, res.ErrText)
	}

	// A placeholder/absent PAT must not be treated as an error before the
	// (network) fetch step; the strict parser accepts the token field form.
	secrets := filepath.Join(dir, "secrets.yaml")
	content := "controller_secret: \"x\"\ngist:\n  token: \"<INPUT_GITHUB_FINE_GRAINED_PAT>\"\n"
	if err := os.WriteFile(secrets, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	res = cmdSafeFetch(secrets, "https://api.github.com/x", out)
	if strings.Contains(res.ErrText, "PAT 包含非法换行字符") || strings.Contains(res.ErrText, "解析失败") {
		t.Fatalf("placeholder token was rejected too early: %q", res.ErrText)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("output must not be created on a failed fetch")
	}
}
