package redact

import (
	"strings"
	"testing"
)

// v4 redaction additions: panel tokens (nzp_) and bearer credentials.

func TestRedactNZPTokenRejectedFromOutput(t *testing.T) {
	tok := "nzp_" + strings.Repeat("Ab3_", 6)
	for _, in := range []string{tok, "pat " + tok + " end", `{"pat":"` + tok + `"}`} {
		if got := Redact(in); strings.Contains(got, tok) || !strings.Contains(got, Redacted) {
			t.Fatalf("nzp token not redacted: %q", got)
		}
	}
	// Short prefixes (fewer than 8 trailing characters) are not tokens.
	if got := Redact("nzp_abc"); got != "nzp_abc" {
		t.Fatalf("short nzp_ prefix changed: %q", got)
	}
}

func TestRedactBearerCredentialRejectedFromOutput(t *testing.T) {
	for _, in := range []string{"bearer CANARYTOKEN1", "x BEARER\tCANARYTOKEN1 y", "Bearer CANARYTOKEN1"} {
		if got := Redact(in); strings.Contains(got, "CANARYTOKEN1") {
			t.Fatalf("bearer credential leaked: %q", got)
		}
	}
	if got := Redact("a bearer-less phrase"); got != "a bearer-less phrase" {
		t.Fatalf("plain text changed: %q", got)
	}
}

func TestSensitiveDetectsEveryForbiddenFamily(t *testing.T) {
	bad := []string{
		"https" + "://x.invalid/a", "http" + "://x", "ss" + "://abc", "vless" + "://a", "trojan" + "://a", "anytls" + "://a",
		"11111111-2222-4333-" + "8444-555555555555", "nzp_x", "-----BEGIN CERTIFICATE-----", "Bearer abc", "x bearer\ty",
	}
	for _, s := range bad {
		if !Sensitive(s) {
			t.Errorf("Sensitive missed family %d", len(s))
		}
	}
	for _, s := range []string{"", "openai.com", "pool_a", "10.0.0.0/8", "label one", "DOMAIN-SUFFIX"} {
		if Sensitive(s) {
			t.Errorf("Sensitive false positive on %q", s)
		}
	}
}
