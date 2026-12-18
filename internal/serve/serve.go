// SPDX-License-Identifier: GPL-3.0-or-later

// Package serve is Route B: a standalone HTTP front end for the homenet-web
// console. It serves the console files (fixed allowlist) and forwards method calls to the
// router binary's existing `homenet __rpcd call <method>` contract path, so
// the router binary itself carries no HTTP code (it never imports this
// package; cmd/homenet/arch_test.go enforces that). Authentication is one
// in-memory Bearer token; there is no RBAC, ACME or database.
package serve

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

// Config is the server configuration.
type Config struct {
	Listen      string        // host:port; loopback unless AllowRemote
	AllowRemote bool          // permit a non-loopback bind
	WWW         string        // directory holding the console files
	Backend     []string      // argv prefix of the router binary, e.g. ["homenet"]
	Token       string        // Bearer token (>= 32 chars)
	CallTimeout time.Duration // backend exec timeout
	Poll        time.Duration // SSE task_status poll interval
	MaxStreams  int32         // concurrent SSE streams
	Methods     map[string]bool
}

const (
	maxBody  = 64 * 1024
	maxReply = 4 * 1024 * 1024
)

var (
	// ErrRemote refuses a non-loopback bind without AllowRemote.
	ErrRemote = errors.New("listen address is not loopback (use --allow-remote)")
	// ErrToken refuses a short token.
	ErrToken = errors.New("token must be at least 32 characters")

	staticFiles = map[string]string{
		"index.html": "text/html; charset=utf-8", "app.css": "text/css; charset=utf-8",
		"app.js": "application/javascript; charset=utf-8", "api.js": "application/javascript; charset=utf-8",
		"qr.js": "application/javascript; charset=utf-8", "lang.js": "application/javascript; charset=utf-8",
		"lang-en.js":       "application/javascript; charset=utf-8",
		"page-overview.js": "application/javascript; charset=utf-8", "page-routes.js": "application/javascript; charset=utf-8", // v2.1.2
		"page-inbound.js": "application/javascript; charset=utf-8", "page-maintenance.js": "application/javascript; charset=utf-8",
	}
	reTaskID = regexp.MustCompile(`^t-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)
	terminal = map[string]bool{"succeeded": true, "failed": true, "recovered": true, "recovery_failed": true, "timed_out": true}
)

// NewToken returns 32 random bytes as 64 hex characters.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CheckListen enforces the loopback default.
func CheckListen(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if allowRemote {
		return nil
	}
	ip := net.ParseIP(host)
	if host == "localhost" || (ip != nil && ip.IsLoopback()) {
		return nil
	}
	return ErrRemote
}

// Server is a configured Route B handler.
type Server struct {
	cfg     Config
	streams atomic.Int32
}

// New validates cfg and returns a server.
func New(cfg Config) (*Server, error) {
	if len(cfg.Token) < 32 {
		return nil, ErrToken
	}
	if err := CheckListen(cfg.Listen, cfg.AllowRemote); err != nil {
		return nil, err
	}
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = 30 * time.Second
	}
	if cfg.Poll <= 0 {
		cfg.Poll = time.Second
	}
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = 8
	}
	if len(cfg.Backend) == 0 {
		cfg.Backend = []string{"homenet"}
	}
	return &Server{cfg: cfg}, nil
}

// Handler is the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "route": "b"})
	})
	mux.HandleFunc("POST /api/v1/call/{method}", s.auth(s.call))
	mux.HandleFunc("GET /api/v1/tasks/{id}/events", s.auth(s.events))
	mux.HandleFunc("GET /{file}", s.static)
	mux.HandleFunc("GET /{$}", s.static)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fail(w, http.StatusNotFound, "E_NOT_FOUND") })
	return headers(mux)
}

func headers(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Cache-Control", "no-store")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		h.ServeHTTP(w, r)
	})
}

// auth requires the Bearer token (constant-time compare; never logged).
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	want := []byte("Bearer " + s.cfg.Token)
	return func(w http.ResponseWriter, r *http.Request) {
		got := []byte(r.Header.Get("Authorization"))
		if subtle.ConstantTimeCompare(got, want) != 1 {
			fail(w, http.StatusUnauthorized, "E_AUTH")
			return
		}
		next(w, r)
	}
}

func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if name == "" {
		name = "index.html"
	}
	ct, ok := staticFiles[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	b, err := os.ReadFile(filepath.Join(s.cfg.WWW, name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Write(b)
}

func (s *Server) call(w http.ResponseWriter, r *http.Request) {
	method := r.PathValue("method")
	if !s.cfg.Methods[method] {
		fail(w, http.StatusNotFound, "E_NOT_FOUND")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		fail(w, http.StatusBadRequest, "E_INVALID_PARAM")
		return
	}
	if len(body) > maxBody {
		fail(w, http.StatusRequestEntityTooLarge, "E_INVALID_PARAM")
		return
	}
	if t := bytes.TrimSpace(body); len(t) > 0 && !json.Valid(t) {
		fail(w, http.StatusBadRequest, "E_INVALID_PARAM")
		return
	}
	out, err := s.backend(r.Context(), method, body)
	if err != nil {
		fail(w, http.StatusBadGateway, "E_UNAVAILABLE")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(out)
}

// backend runs `<bin> __rpcd call <method>` with the params on stdin and
// returns its single JSON object (the same path rpcd uses).
func (s *Server) backend(ctx context.Context, method string, params []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.CallTimeout)
	defer cancel()
	argv := append(append([]string{}, s.cfg.Backend[1:]...), "__rpcd", "call", method)
	cmd := exec.CommandContext(ctx, s.cfg.Backend[0], argv...)
	cmd.Stdin = bytes.NewReader(params)
	var out bytes.Buffer
	cmd.Stdout = &limited{w: &out, n: maxReply}
	cmd.Stderr = io.Discard
	cmd.Run() // rpcd semantics: business errors exit 0, usage errors exit 1 with a JSON body
	b := bytes.TrimSpace(out.Bytes())
	if len(b) == 0 || b[0] != '{' || !json.Valid(b) {
		return nil, errors.New("backend produced no JSON object")
	}
	return b, nil
}

type limited struct {
	w io.Writer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if len(p) > l.n {
		return 0, errors.New("backend reply too large")
	}
	l.n -= len(p)
	return l.w.Write(p)
}

// events streams task_status as SSE until a terminal state, the client goes
// away or the server shuts down.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reTaskID.MatchString(id) {
		fail(w, http.StatusBadRequest, "E_INVALID_PARAM")
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		fail(w, http.StatusInternalServerError, "E_INTERNAL")
		return
	}
	if s.streams.Add(1) > s.cfg.MaxStreams {
		s.streams.Add(-1)
		fail(w, http.StatusTooManyRequests, "E_RATE_LIMIT")
		return
	}
	defer s.streams.Add(-1)
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	params, _ := json.Marshal(map[string]string{"task_id": id})
	t := time.NewTicker(s.cfg.Poll)
	defer t.Stop()
	for {
		b, err := s.backend(r.Context(), "task_status", params)
		if r.Context().Err() != nil {
			return
		}
		if err != nil {
			b = []byte(`{"ok":false,"code":"E_UNAVAILABLE","envelope":{"v":1,"ok":false,"code":"E_UNAVAILABLE"}}`)
		}
		w.Write([]byte("event: status\ndata: "))
		w.Write(b)
		w.Write([]byte("\n\n"))
		fl.Flush()
		var st struct {
			OK    bool   `json:"ok"`
			State string `json:"state"`
			Stale bool   `json:"stale"`
		}
		json.Unmarshal(b, &st)
		if !st.OK || st.Stale || terminal[st.State] {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
		}
	}
}

// StreamCount is the number of open SSE streams (tests).
func (s *Server) StreamCount() int32 { return s.streams.Load() }

func fail(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"ok": false, "code": code,
		"envelope": map[string]any{"v": 1, "ok": false, "code": code}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(b)
}

// MethodsFromACL reads the method set from contracts/acl-groups.json bytes.
func MethodsFromACL(b []byte) (map[string]bool, error) {
	var doc struct {
		Groups map[string]struct {
			Methods []string `json:"methods"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, g := range doc.Groups {
		for _, m := range g.Methods {
			out[m] = true
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no methods in acl-groups")
	}
	return out, nil
}

// Redact removes the token from s (defence in depth for any log line).
func Redact(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "<token>")
}
