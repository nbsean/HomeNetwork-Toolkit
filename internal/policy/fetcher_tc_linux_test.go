//go:build linux

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #11 test_p0_security.py:51 (test_redirect_handler_blocks_cross_domain_and_
// strips_auth), equivalent invariant for the Go curl transport
// (platform.go FetchURLToFile, fetcher.go:62): a PATH curl stub captures
// argv and stdin. curl follows redirects (-L) but never with
// --location-trusted, so it does not forward Authorization to another host;
// the PAT is only in the -K - stdin config, never in argv; a final URL off
// the whitelist is rejected and no output file is created.
func TestTC_SafeFetch_RedirectInvariant(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	argvF, stdinF := filepath.Join(dir, "argv.txt"), filepath.Join(dir, "stdin.txt")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argvF + "'\ncat > '" + stdinF + "'\n" +
		"while [ $# -gt 0 ]; do [ \"$1\" = -o ] && { printf 'payload: []\\n' > \"$2\"; }; shift; done\n" +
		"printf '200\\nhttps://attacker.invalid/steal\\n'\n"
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	token := "github_pat_" + strings.Repeat("Q", 40)
	secrets := filepath.Join(dir, "secrets.yaml")
	tbWrite(t, secrets, "controller_secret: \"x\"\ngist:\n  token: \""+token+"\"\n", 0o600)
	out := filepath.Join(dir, "rules.yaml")

	res := cmdSafeFetch(secrets, "https://api.github.com/repos/o/r/contents/f", out)
	if res.Code != 1 || !strings.Contains(res.ErrText, "最终响应地址未通过白名单校验") {
		t.Fatalf("cross-domain final URL must be rejected: (%d, %q)", res.Code, res.ErrText)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("output must not be created: %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 4 {
		t.Fatalf("temp download file left behind: %v", ents)
	}
	argvRaw, _ := os.ReadFile(argvF)
	argv := strings.Split(strings.TrimRight(string(argvRaw), "\n"), "\n")
	has := func(a string) bool {
		for _, x := range argv {
			if x == a {
				return true
			}
		}
		return false
	}
	if !has("-L") || has("--location-trusted") || !has("-K") || !has("-") {
		t.Fatalf("curl argv must carry -L and -K -, never --location-trusted: %v", argv)
	}
	if strings.Contains(string(argvRaw), token) || strings.Contains(string(argvRaw), "Authorization") {
		t.Fatalf("PAT/Authorization leaked into argv: %v", argv)
	}
	stdinRaw, _ := os.ReadFile(stdinF)
	if !strings.Contains(string(stdinRaw), `header = "Authorization: Bearer `+token+`"`) {
		t.Fatalf("PAT must be sent only in the -K - stdin config: %q", stdinRaw)
	}
	if strings.Contains(res.ErrText, token) {
		t.Fatalf("PAT leaked into stderr")
	}
}
