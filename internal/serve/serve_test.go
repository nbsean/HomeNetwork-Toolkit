// SPDX-License-Identifier: GPL-3.0-or-later

package serve

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The fake backend is this test binary re-executed with HN_FAKE_BACKEND=1:
// it answers `__rpcd call <method>` like the router binary would.
func TestMain(m *testing.M) {
	if os.Getenv("HN_FAKE_BACKEND") == "1" {
		fakeBackend()
		return
	}
	os.Exit(m.Run())
}

func fakeBackend() {
	a := os.Args
	method := a[len(a)-1]
	in, _ := io.ReadAll(os.Stdin)
	switch method {
	case "status":
		os.Stdout.WriteString(`{"ok":true,"method":"status","contract":2,"envelope":{"v":1,"ok":true,"code":"ok"}}`)
	case "echo_len":
		os.Stdout.WriteString(`{"ok":true,"n":` + itoa(len(in)) + `}`)
	case "task_status":
		var p map[string]string
		json.Unmarshal(in, &p)
		if os.Getenv("HN_FAKE_STALE") == "1" {
			os.Stdout.WriteString(`{"ok":true,"state":"running","stale":true}`)
			return
		}
		cnt := filepath.Join(os.Getenv("HN_FAKE_DIR"), p["task_id"])
		b, _ := os.ReadFile(cnt)
		n := len(b)
		os.WriteFile(cnt, append(b, 'x'), 0o600)
		state := "running"
		if n >= 2 && os.Getenv("HN_FAKE_NEVER_ENDS") != "1" {
			state = "succeeded"
		}
		os.Stdout.WriteString(`{"ok":true,"method":"task_status","task_id":"` + p["task_id"] + `","state":"` + state + `"}`)
	case "garbage":
		os.Stdout.WriteString("not json")
	default:
		os.Stdout.WriteString(`{"ok":false,"error":"E_USAGE","detail":"unsupported method"}`)
		os.Exit(1)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

const tok = "qa-route-b-token-" + "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX" // synthetic, not hex

func newTest(t *testing.T, mut func(*Config)) (*Server, *httptest.Server) {
	t.Helper()
	exe, _ := os.Executable()
	www := t.TempDir()
	for f := range staticFiles {
		os.WriteFile(filepath.Join(www, f), []byte("/* "+f+" */"), 0o644)
	}
	os.WriteFile(filepath.Join(www, "secret.txt"), []byte("nope"), 0o644)
	dir := t.TempDir()
	t.Setenv("HN_FAKE_BACKEND", "1")
	t.Setenv("HN_FAKE_DIR", dir)
	cfg := Config{Listen: "127.0.0.1:0", WWW: www, Backend: []string{exe}, Token: tok, Poll: 20 * time.Millisecond,
		Methods: map[string]bool{"status": true, "echo_len": true, "task_status": true, "garbage": true}}
	if mut != nil {
		mut(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

func req(t *testing.T, method, url, auth, body string) (*http.Response, string) {
	t.Helper()
	r, _ := http.NewRequest(method, url, strings.NewReader(body))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func TestAuthRequiredAndTokenNeverEchoed(t *testing.T) {
	_, ts := newTest(t, nil)
	for _, a := range []string{"", "Bearer", "Bearer " + tok[:63], "Bearer " + tok + "x", "bearer " + tok, tok} {
		resp, body := req(t, "POST", ts.URL+"/api/v1/call/status", a, "{}")
		if resp.StatusCode != 401 || !strings.Contains(body, `"E_AUTH"`) || strings.Contains(body, tok) {
			t.Fatalf("auth %q: %d %s", a, resp.StatusCode, body)
		}
	}
	resp, body := req(t, "POST", ts.URL+"/api/v1/call/status", "Bearer "+tok, "{}")
	if resp.StatusCode != 200 || !strings.Contains(body, `"contract":2`) || strings.Contains(body, tok) {
		t.Fatalf("authorised call: %d %s", resp.StatusCode, body)
	}
	if resp, _ := req(t, "GET", ts.URL+"/api/v1/health", "", ""); resp.StatusCode != 200 {
		t.Fatalf("health needs no auth: %d", resp.StatusCode)
	}
}

func TestMethodAllowlistBodyLimitAndBackendFailure(t *testing.T) {
	_, ts := newTest(t, nil)
	a := "Bearer " + tok
	if resp, body := req(t, "POST", ts.URL+"/api/v1/call/secret_dump", a, "{}"); resp.StatusCode != 404 || !strings.Contains(body, "E_NOT_FOUND") {
		t.Fatalf("unlisted method: %d %s", resp.StatusCode, body)
	}
	if resp, _ := req(t, "POST", ts.URL+"/api/v1/call/echo_len", a, strings.Repeat("x", maxBody+1)); resp.StatusCode != 413 {
		t.Fatalf("oversized body: %d", resp.StatusCode)
	}
	if resp, _ := req(t, "POST", ts.URL+"/api/v1/call/echo_len", a, "{not json"); resp.StatusCode != 400 {
		t.Fatalf("invalid json: %d", resp.StatusCode)
	}
	if resp, body := req(t, "POST", ts.URL+"/api/v1/call/echo_len", a, `{"a":1}`); resp.StatusCode != 200 || !strings.Contains(body, `"n":7`) {
		t.Fatalf("params on stdin: %d %s", resp.StatusCode, body)
	}
	if resp, body := req(t, "POST", ts.URL+"/api/v1/call/garbage", a, ""); resp.StatusCode != 502 || !strings.Contains(body, "E_UNAVAILABLE") {
		t.Fatalf("non-JSON backend: %d %s", resp.StatusCode, body)
	}
	if resp, _ := req(t, "GET", ts.URL+"/api/v1/call/status", a, ""); resp.StatusCode == 200 {
		t.Fatal("GET call accepted")
	}
}

func TestStaticAllowlistAndHeaders(t *testing.T) {
	_, ts := newTest(t, nil)
	resp, body := req(t, "GET", ts.URL+"/", "", "")
	if resp.StatusCode != 200 || body != "/* index.html */" {
		t.Fatalf("index: %d %q", resp.StatusCode, body)
	}
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Cache-Control", "X-Frame-Options"} {
		if resp.Header.Get(h) == "" {
			t.Fatalf("missing header %s", h)
		}
	}
	for _, p := range []string{"/secret.txt", "/../serve.go", "/%2e%2e/serve.go", "/app.js/../secret.txt", "/sub/app.js"} {
		if resp, body := req(t, "GET", ts.URL+p, "", ""); resp.StatusCode == 200 && body == "nope" {
			t.Fatalf("%s served the non-allowlisted file", p)
		} else if resp.StatusCode == 200 && strings.HasPrefix(p, "/sub") {
			t.Fatalf("%s served", p)
		}
	}
}

func TestListenLoopbackDefault(t *testing.T) {
	for _, c := range []struct {
		addr   string
		remote bool
		ok     bool
	}{
		{"127.0.0.1:8091", false, true}, {"[::1]:8091", false, true}, {"localhost:8091", false, true},
		{"0.0.0.0:8091", false, false}, {"192.0.2.10:8091", false, false}, {"[::]:8091", false, false},
		{"0.0.0.0:8091", true, true},
	} {
		if err := CheckListen(c.addr, c.remote); (err == nil) != c.ok {
			t.Fatalf("CheckListen(%s, %v) = %v", c.addr, c.remote, err)
		}
	}
	if _, err := New(Config{Listen: "127.0.0.1:1", Token: "short"}); err != ErrToken {
		t.Fatalf("short token accepted: %v", err)
	}
}

func readEvents(t *testing.T, r io.Reader, max int) []string {
	t.Helper()
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() && len(out) < max {
		if l := sc.Text(); strings.HasPrefix(l, "data: ") {
			out = append(out, strings.TrimPrefix(l, "data: "))
		}
	}
	return out
}

func TestSSEStreamsUntilTerminal(t *testing.T) {
	s, ts := newTest(t, nil)
	r, _ := http.NewRequest("GET", ts.URL+"/api/v1/tasks/t-20260101T000000Z-0000000a/events", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type %q", ct)
	}
	ev := readEvents(t, resp.Body, 10)
	if len(ev) != 3 || !strings.Contains(ev[0], `"running"`) || !strings.Contains(ev[2], `"succeeded"`) {
		t.Fatalf("events %v", ev)
	}
	waitStreams(t, s, 0)
	if resp, _ := req(t, "GET", ts.URL+"/api/v1/tasks/../../etc/events", "Bearer "+tok, ""); resp.StatusCode == 200 {
		t.Fatal("bad task id accepted")
	}
}

func waitStreams(t *testing.T, s *Server, want int32) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if s.StreamCount() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("streams = %d, want %d", s.StreamCount(), want)
}

func TestSSEClientDisconnectLeaksNothing(t *testing.T) {
	t.Setenv("HN_FAKE_NEVER_ENDS", "1")
	s, ts := newTest(t, nil)
	t.Setenv("HN_FAKE_NEVER_ENDS", "1")
	base := runtime.NumGoroutine()
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		r, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/v1/tasks/t-20260101T000000Z-0000000b/events", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		readEvents(t, resp.Body, 2)
		cancel()
		resp.Body.Close()
	}
	waitStreams(t, s, 0)
	http.DefaultClient.CloseIdleConnections()
	for i := 0; i < 200 && runtime.NumGoroutine() > base+2; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if g := runtime.NumGoroutine(); g > base+2 {
		t.Fatalf("goroutines %d after disconnects (base %d)", g, base)
	}
}

func TestSSEStreamLimit(t *testing.T) {
	t.Setenv("HN_FAKE_NEVER_ENDS", "1")
	s, ts := newTest(t, func(c *Config) { c.MaxStreams = 1 })
	t.Setenv("HN_FAKE_NEVER_ENDS", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/v1/tasks/t-20260101T000000Z-0000000c/events", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	readEvents(t, resp.Body, 1)
	if resp2, _ := req(t, "GET", ts.URL+"/api/v1/tasks/t-20260101T000000Z-0000000d/events", "Bearer "+tok, ""); resp2.StatusCode != 429 {
		t.Fatalf("second stream: %d", resp2.StatusCode)
	}
	cancel()
	waitStreams(t, s, 0)
}

func TestShutdownDrains(t *testing.T) {
	t.Setenv("HN_FAKE_NEVER_ENDS", "1")
	s, _ := newTest(t, nil)
	t.Setenv("HN_FAKE_NEVER_ENDS", "1")
	srv := &http.Server{Handler: s.Handler()}
	ln := httptest.NewUnstartedServer(nil).Listener
	go srv.Serve(ln)
	url := "http://" + ln.Addr().String()
	r, _ := http.NewRequest("GET", url+"/api/v1/tasks/t-20260101T000000Z-0000000e/events", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	readEvents(t, resp.Body, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { time.Sleep(50 * time.Millisecond); resp.Body.Close() }()
	if err := srv.Shutdown(ctx); err != nil {
		srv.Close()
		t.Fatalf("shutdown did not drain: %v", err)
	}
	waitStreams(t, s, 0)
}

// The token comparison is constant-time and the token never reaches a
// log/print call (AST over the package and the command).
func TestConstantTimeCompareAndNoTokenLogging(t *testing.T) {
	src, _ := os.ReadFile("serve.go")
	if !bytes.Contains(src, []byte("subtle.ConstantTimeCompare(got, want)")) {
		t.Fatal("auth must use crypto/subtle.ConstantTimeCompare")
	}
	for _, f := range []string{"serve.go", filepath.Join("..", "..", "cmd", "homenet-serve", "main.go")} {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := c.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && (x.Name == "log" || (x.Name == "fmt" && strings.HasPrefix(sel.Sel.Name, "Print"))) {
				t.Errorf("%s: %s.%s (use stderr writes only)", f, x.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestEmbeddedACLEqualsContract(t *testing.T) {
	a, err1 := os.ReadFile(filepath.Join("..", "..", "contracts", "acl-groups.json"))
	b, err2 := os.ReadFile(filepath.Join("..", "..", "cmd", "homenet-serve", "acl-groups.json"))
	if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
		t.Fatal("cmd/homenet-serve/acl-groups.json must equal contracts/acl-groups.json")
	}
	m, err := MethodsFromACL(a)
	if err != nil || len(m) != 38 || !m["media_unpin"] || !m["secret_batch"] || m["task_start_vps_cleanup"] || !m["status"] || !m["task_start_acme_renew"] {
		t.Fatalf("methods %d %v", len(m), err)
	}
	if Redact("x "+tok+" y", tok) != "x <token> y" {
		t.Fatal("redact")
	}
}

func TestSSEStopsOnStaleRunner(t *testing.T) {
	t.Setenv("HN_FAKE_STALE", "1")
	s, ts := newTest(t, nil)
	r, _ := http.NewRequest("GET", ts.URL+"/api/v1/tasks/t-20260101T000000Z-0000000a/events", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ev := readEvents(t, resp.Body, 2); len(ev) != 1 || !strings.Contains(ev[0], `"stale":true`) {
		t.Fatal(ev)
	}
	waitStreams(t, s, 0)
}
