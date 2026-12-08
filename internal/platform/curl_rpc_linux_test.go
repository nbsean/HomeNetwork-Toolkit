//go:build linux

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// v2.4.0: a body too long for one curl config line (OpenWrt curl 7.83 stops
// at 102,385 value bytes) is read from a pipe on fd 3: the config names
// /proc/self/fd/3, the body arrives byte for byte, and neither argv nor the
// environment carries the token or the body.
func TestCurlJSONRPCSecretLargeBodyOverFD3(t *testing.T) {
	dir := t.TempDir()
	rec := filepath.Join(dir, "rec")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + rec + ".argv'\n" +
		"env > '" + rec + ".env'\n" +
		"cat > '" + rec + ".stdin'\n" +
		// like curl: data-binary "@<path>" sends the file, without "@" the literal text
		"src=$(sed -n 's/^data-binary = \"@\\(.*\\)\"$/\\1/p' '" + rec + ".stdin')\n" +
		"if [ -n \"$src\" ]; then cat \"$src\"; else sed -n 's/^data-binary = \"\\(.*\\)\"$/\\1/p' '" + rec + ".stdin'; fi > '" + rec + ".fd3'\n" +
		"printf '%s' '{\"jsonrpc\":\"2.0\",\"id\":1}\n200\napplication/json'\n"
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs.write","arguments":{"content":"` +
		strings.Repeat(`a\"b\\c`, 20000) + `"}}}`)
	tok := []byte(rpcTestTok)
	r, err := CurlJSONRPCSecret(context.Background(), rpcTestURL, tok, body, false)
	if err != nil || r.HTTPCode != 200 {
		t.Fatalf("reply %+v err %v", r, err)
	}
	fd3, _ := os.ReadFile(rec + ".fd3")
	stdin, _ := os.ReadFile(rec + ".stdin")
	argv, _ := os.ReadFile(rec + ".argv")
	env, _ := os.ReadFile(rec + ".env")
	if string(fd3) != string(body) {
		t.Fatalf("fd 3 got %d bytes, want %d", len(fd3), len(body))
	}
	if !strings.Contains(string(stdin), `data-binary = "@/proc/self/fd/3"`) || strings.Contains(string(stdin), "data-raw") ||
		!strings.Contains(string(stdin), "Bearer "+rpcTestTok) || len(stdin) > 1024 {
		t.Fatalf("stdin config %q", stdin)
	}
	for name, s := range map[string]string{"argv": string(argv), "env": string(env)} {
		for _, bad := range []string{rpcTestTok, "Bearer", "tools/call", "fs.write"} {
			if strings.Contains(s, bad) {
				t.Fatalf("%s carries %q", name, bad)
			}
		}
	}
	// a short body still travels in the config, as before
	small := []byte(`{"jsonrpc":"2.0","id":2}`)
	if _, err := CurlJSONRPCSecret(context.Background(), rpcTestURL, tok, small, false); err != nil {
		t.Fatal(err)
	}
	stdin, _ = os.ReadFile(rec + ".stdin")
	if !strings.Contains(string(stdin), "data-raw = ") {
		t.Fatalf("small body not inline: %q", stdin)
	}
}

// review 2026-12-08: a curl that never reads fd 3 must not hold the caller
// past its context (the body is larger than a pipe buffer).
func TestCurlJSONRPCSecretLargeBodyCancel(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte("#!/bin/sh\ncat > /dev/null\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	body := []byte(`{"jsonrpc":"2.0","id":1,"params":{"content":"` + strings.Repeat("a", 400<<10) + `"}}`)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err := CurlJSONRPCSecret(ctx, rpcTestURL, []byte(rpcTestTok), body, false)
	if err == nil || time.Since(t0) > 5*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(t0))
	}
}
