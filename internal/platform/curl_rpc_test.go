package platform

import (
	"strings"
	"testing"
)

var (
	rpcTestTok = "nzp_" + "CANARYPAT0003abcdefgh"
	rpcTestURL = "https" + "://panel.example.invalid/mcp"
)

func TestCurlQuoteEscapesAndRefusesLineBreaks(t *testing.T) {
	got, ok := curlQuote(`a\b"c`)
	if !ok || got != `"a\\b\"c"` {
		t.Fatalf("quote: %s", got)
	}
	for _, bad := range []string{"a\rb", "a\nb", "a\x00b"} {
		if _, ok := curlQuote(bad); ok {
			t.Fatalf("control accepted: %q", bad)
		}
	}
}

func TestCurlRPCConfigRefusesInjection(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0"}`)
	for _, c := range []struct{ url, tok string }{
		{rpcTestURL + "\nurl = \"https://evil.invalid\"", rpcTestTok},
		{rpcTestURL, rpcTestTok + "\r\nheader = \"X: y\""},
		{rpcTestURL, rpcTestTok + "\x00"},
		{rpcTestURL + "\x00", rpcTestTok},
		{"http" + "://panel.example.invalid/mcp", rpcTestTok},
		{rpcTestURL, ""},
	} {
		if _, err := curlRPCConfig(c.url, c.tok, body); err != ErrCurlConfig {
			t.Fatalf("config accepted (%d url bytes)", len(c.url))
		}
	}
	if _, err := curlRPCConfig(rpcTestURL, rpcTestTok, []byte("{\n}")); err != ErrCurlConfig {
		t.Fatal("multi-line body accepted")
	}
	cfg, err := curlRPCConfig(rpcTestURL, rpcTestTok, []byte(`{"a":"x\"y\\z"}`))
	if err != nil || strings.Count(cfg, "\n") != 7 || !strings.Contains(cfg, `data-raw = "{\"a\":\"x\\\"y\\\\z\"}"`) {
		t.Fatalf("config shape:\n%s", strings.ReplaceAll(cfg, rpcTestTok, "<tok>"))
	}
	if !strings.Contains(cfg, `header = "Authorization: Bearer `+rpcTestTok+`"`) || !strings.Contains(cfg, `url = "`+rpcTestURL+`"`) {
		t.Fatal("url/header missing from stdin config")
	}
}

func TestCurlRPCArgsFixed(t *testing.T) {
	want := "--proto =https --proto-redir =https --max-redirs 0 --connect-timeout 5 --max-time 15 --max-filesize 1048576 -K -"
	if strings.Join(curlRPCArgs, " ") != want {
		t.Fatalf("argv: %v", curlRPCArgs)
	}
}

// T-C V2-5: the deploy fs.write / server.exec argv is pinned token by
// token; it differs from curlRPCArgs only in --max-time 170.
func TestCurlRPCLongArgsFixed(t *testing.T) {
	want := []string{"--proto", "=https", "--proto-redir", "=https", "--max-redirs", "0",
		"--connect-timeout", "5", "--max-time", "170", "--max-filesize", "1048576", "-K", "-"}
	if len(curlRPCLongArgs) != len(want) {
		t.Fatalf("argv: %v", curlRPCLongArgs)
	}
	for i := range want {
		if curlRPCLongArgs[i] != want[i] {
			t.Fatalf("argv[%d]=%q want %q", i, curlRPCLongArgs[i], want[i])
		}
	}
}

func TestParseRPCReply(t *testing.T) {
	r, err := parseRPCReply([]byte("{\"a\":1}\n200\napplication/json"))
	if err != nil || r.HTTPCode != 200 || r.ContentType != "application/json" || string(r.Body) != `{"a":1}` {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := parseRPCReply([]byte("garbage")); err == nil {
		t.Fatal("garbage accepted")
	}
}
