package policy

import "testing"

func TestURLHelpers(t *testing.T) {
	if h, ok := URLHost("https://WWW.Example.com:443/x"); !ok || h != "www.example.com" {
		t.Fatalf("URLHost: %q %v", h, ok)
	}
	if h, _ := URLHost("/relative"); h != "www.gstatic.com" {
		t.Fatalf("URLHost default: %q", h)
	}
	if q := URLQuote("a b/c?d=é"); q != "a%20b%2Fc%3Fd%3D%C3%A9" {
		t.Fatalf("URLQuote: %q", q)
	}
	if l := CurlProxyUserLine(`u:p"\é`); l != `proxy-user = "u:p\"\\\u00e9"` {
		t.Fatalf("CurlProxyUserLine: %q", l)
	}
}
