package redact

import (
	"os"
	"strings"
	"testing"
)

func TestRedactRules(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"r1_private_key", "x -----BEGIN PRIVATE KEY----- y", Redacted},
		{"r2_http", "visit https://user:pass@example.invalid/a?b=c now", "visit " + Redacted + " now"},
		{"r3_vless", "u=vless://u:p@h:1", "u=" + Redacted},
		{"r4_secret", "secret: INJECTED_SECRET", "secret: " + Redacted},
		{"r4_password_colon", "password: hunter2", "password: " + Redacted},
		{"r4_token_eq", "token=abc123", "token=" + Redacted},
		{"r5_ghp", "tok ghp_abcdefghijklmnopqrstuvwx end", "tok " + Redacted + " end"},
		{"r5_pat", "github_pat_abcdefghijklmnopqrstuvwx", Redacted},
		{"r5_auth", "Authorization: Bearer abc", Redacted},
		{"r6_bare_uuid", "x 11111111-2222-4333-8444-555555555555 y", Redacted},
		{"clean", "plain text without secrets", "plain text without secrets"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Redact(c.in); got != c.want {
				t.Fatalf("Redact(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestCorpusFullCoverage(t *testing.T) {
	b, err := os.ReadFile("testdata/corpus.txt")
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 0 {
		t.Fatal("corpus is empty")
	}
	for i, line := range lines {
		if line == "" {
			continue
		}
		out := Redact(line)
		if !strings.Contains(out, Redacted) {
			t.Errorf("corpus line %d not redacted: %q -> %q", i+1, line, out)
		}
	}
}

func TestLineAndStringFrozenEntryPoints(t *testing.T) {
	if String("token=abc") != Redact("token=abc") {
		t.Fatal("String must equal Redact")
	}
	if got := Line("a\r\nb password: x"); got != "ab password: "+Redacted {
		t.Fatalf("Line = %q", got)
	}
}

func TestNewWriterRedactsPerLineAndBoundsPartial(t *testing.T) {
	var b strings.Builder
	w := NewWriter(&b)
	_, _ = w.Write([]byte("ok line\nsecret: CANARY12345"))
	_, _ = w.Write([]byte("678\n" + strings.Repeat("x", 5000) + "\ntail"))
	if err := w.(interface{ Flush() error }).Flush(); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Contains(out, "CANARY") {
		t.Fatalf("split secret leaked: %q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 4 || lines[0] != "ok line" || lines[3] != "tail" || len(lines[2]) > maxPendingLine+20 {
		t.Fatalf("lines: %d %q", len(lines), lines[0])
	}
}
