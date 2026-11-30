//go:build linux

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeCurl installs a curl stub on PATH that records argv, env and stdin,
// prints a reply on stdout and noise (with the token) on stderr.
func fakeCurl(t *testing.T, reply string, rc int) string {
	t.Helper()
	dir := t.TempDir()
	rec := filepath.Join(dir, "rec")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + rec + ".argv'\n" +
		"env > '" + rec + ".env'\n" +
		"cat > '" + rec + ".stdin'\n" +
		"echo \"curl: (6) failed $(grep -o 'nzp_[A-Za-z0-9]*' '" + rec + ".stdin')\" >&2\n" +
		"printf '%s' '" + reply + "'\n" +
		"exit " + string(rune('0'+rc)) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return rec
}

func TestCurlJSONRPCArgvEnvCarryNoSecret(t *testing.T) {
	rec := fakeCurl(t, "{\"jsonrpc\":\"2.0\",\"id\":1}\n200\napplication/json", 0)
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"meta.whoami","arguments":{}}}`)
	r, err := CurlJSONRPC(context.Background(), rpcTestURL, rpcTestTok, body)
	if err != nil || r.HTTPCode != 200 || string(r.Body) != `{"jsonrpc":"2.0","id":1}` {
		t.Fatalf("reply %+v err %v", r, err)
	}
	argv, _ := os.ReadFile(rec + ".argv")
	env, _ := os.ReadFile(rec + ".env")
	stdin, _ := os.ReadFile(rec + ".stdin")
	for name, s := range map[string]string{"argv": string(argv), "env": string(env)} {
		for _, bad := range []string{"nzp_", "Bearer", "bearer", "panel.example.invalid", "tools/call", "jsonrpc"} {
			if strings.Contains(s, bad) {
				t.Fatalf("%s carries %q", name, bad)
			}
		}
	}
	got := strings.Fields(string(argv))
	want := strings.Fields("--proto =https --proto-redir =https --max-redirs 0 --connect-timeout 5 --max-time 15 --max-filesize 1048576 -K -")
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("argv %v", got)
	}
	if !strings.Contains(string(stdin), "Bearer "+rpcTestTok) || !strings.Contains(string(stdin), "tools/call") {
		t.Fatal("stdin config incomplete")
	}
}

func TestCurlJSONRPCFailureHidesStderr(t *testing.T) {
	fakeCurl(t, "", 6)
	_, err := CurlJSONRPC(context.Background(), rpcTestURL, rpcTestTok, []byte(`{"a":1}`))
	if err != ErrCurlFailed || strings.Contains(err.Error(), "nzp_") || strings.Contains(err.Error(), "curl:") {
		t.Fatalf("err %v", err)
	}
}

func TestCurlJSONRPCRefusesBeforeSpawn(t *testing.T) {
	rec := fakeCurl(t, "", 0)
	if _, err := CurlJSONRPC(context.Background(), rpcTestURL+"\n", rpcTestTok, []byte(`{}`)); err != ErrCurlConfig {
		t.Fatal(err)
	}
	if _, err := os.Stat(rec + ".argv"); !os.IsNotExist(err) {
		t.Fatal("curl spawned for a refused config")
	}
}

func TestCurlJSONRPCOversizeReply(t *testing.T) {
	fakeCurl(t, strings.Repeat("x", curlRPCMaxReply+1024)+"\n200\napplication/json", 0)
	if _, err := CurlJSONRPC(context.Background(), rpcTestURL, rpcTestTok, []byte(`{}`)); err != ErrCurlFailed {
		t.Fatal("oversize reply accepted")
	}
}
