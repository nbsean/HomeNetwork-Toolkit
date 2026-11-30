package platform

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
)

// CurlJSONRPC is the only transport of the Nezha V2 MCP read side: one
// HTTPS POST of a single-line compact JSON-RPC body, one buffered reply.
// The argv is fixed (curlRPCArgs); the URL, the Authorization header and
// the body travel only through curl's stdin config (-K -), so no token,
// panel URL or request body ever appears in argv or the environment.
// curl's stderr is discarded (never captured, never logged). The reply is
// capped at 1 MiB plus the status trailer. FetchURLToFile (v3) is separate
// and unchanged.

// curlRPCArgs is the fixed MCP argv (blueprint 2.6).
var curlRPCArgs = []string{
	"--proto", "=https", "--proto-redir", "=https", "--max-redirs", "0",
	"--connect-timeout", "5", "--max-time", "15", "--max-filesize", "1048576", "-K", "-",
}

const curlRPCMaxReply = 1 << 20

// Errors of CurlJSONRPC; none carries curl output or any request value.
var (
	ErrCurlConfig = errors.New("refused curl config value")
	ErrCurlFailed = errors.New("mcp transport failed")
)

// RPCReply is one HTTP reply: status code, content type and body.
type RPCReply struct {
	HTTPCode    int
	ContentType string
	Body        []byte
}

// curlQuote renders s as a double-quoted curl config value. CR, LF and NUL
// are refused (they would end the directive or truncate it); backslash and
// double quote are escaped.
func curlQuote(s string) (string, bool) {
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", false
	}
	b := make([]byte, 0, len(s)+8)
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' || s[i] == '"' {
			b = append(b, '\\')
		}
		b = append(b, s[i])
	}
	return string(append(b, '"')), true
}

// curlRPCConfig builds the stdin config: one directive per line, every
// value double-quoted. The token appears only here, in curl's stdin.
func curlRPCConfig(url, token string, body []byte) (string, error) {
	u, ok1 := curlQuote(url)
	h, ok2 := curlQuote("Authorization: Bearer " + token)
	d, ok3 := curlQuote(string(body))
	if !ok1 || !ok2 || !ok3 || !strings.HasPrefix(url, "https://") || token == "" || len(body) == 0 {
		return "", ErrCurlConfig
	}
	return "silent\nurl = " + u + "\nheader = " + h +
		"\nheader = \"Content-Type: application/json\"\nheader = \"Accept: application/json\"\n" +
		"data-raw = " + d + "\nwrite-out = \"\\n%{http_code}\\n%{content_type}\"\n", nil
}

// CurlJSONRPC posts body to url with a bearer token. Any curl failure is
// ErrCurlFailed without detail.
func CurlJSONRPC(ctx context.Context, url, token string, body []byte) (RPCReply, error) {
	cfg, err := curlRPCConfig(url, token, body)
	if err != nil {
		return RPCReply{}, err
	}
	return curlRun(ctx, curlRPCArgs, strings.NewReader(cfg))
}

// T-C V2-5: curlRPCLongArgs is the fixed argv of the one-click deploy's
// server.exec call only (fs.write uses curlRPCArgs): identical to
// curlRPCArgs except --max-time 170. This is the single timeout exception
// to the read-side argv (blueprint :116): server.exec 170 s = remote exec
// timeout 150 s + margin.
var curlRPCLongArgs = []string{
	"--proto", "=https", "--proto-redir", "=https", "--max-redirs", "0",
	"--connect-timeout", "5", "--max-time", "170", "--max-filesize", "1048576", "-K", "-",
}

// CurlJSONRPCSecret is CurlJSONRPC for a one-time token held in a byte
// slice (T-C V2-5, one-click deploy): the token is copied only into the
// curl stdin config buffer, which is overwritten with clear() once curl
// exits. The token must be [A-Za-z0-9_-] only. long selects curlRPCLongArgs.
func CurlJSONRPCSecret(ctx context.Context, url string, token, body []byte, long bool) (RPCReply, error) {
	cfg, err := curlRPCConfigSecret(url, token, body)
	if err != nil {
		return RPCReply{}, err
	}
	defer clear(cfg)
	args := curlRPCArgs
	if long {
		args = curlRPCLongArgs
	}
	return curlRun(ctx, args, bytes.NewReader(cfg))
}

// curlRPCConfigSecret is curlRPCConfig with the token appended as raw bytes
// (its closed charset needs no escaping).
func curlRPCConfigSecret(url string, token, body []byte) ([]byte, error) {
	u, ok1 := curlQuote(url)
	d, ok2 := curlQuote(string(body))
	if !ok1 || !ok2 || !strings.HasPrefix(url, "https://") || len(token) == 0 || len(body) == 0 {
		return nil, ErrCurlConfig
	}
	for _, c := range token {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return nil, ErrCurlConfig
		}
	}
	cfg := make([]byte, 0, len(u)+len(d)+len(token)+256)
	cfg = append(cfg, "silent\nurl = "+u+"\nheader = \"Authorization: Bearer "...)
	cfg = append(cfg, token...)
	cfg = append(cfg, "\"\nheader = \"Content-Type: application/json\"\nheader = \"Accept: application/json\"\n"+
		"data-raw = "+d+"\nwrite-out = \"\\n%{http_code}\\n%{content_type}\"\n"...)
	return cfg, nil
}

// curlRun runs curl with a fixed argv and the stdin config.
func curlRun(ctx context.Context, args []string, cfg io.Reader) (RPCReply, error) {
	var out limitedBuffer
	out.max = curlRPCMaxReply + 512
	cmd := newCmd("curl", args, nil, "", cfg, &out, io.Discard)
	var err error
	if err := cmd.Start(); err != nil {
		return RPCReply{}, ErrCurlFailed
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-done
		return RPCReply{}, ErrCurlFailed
	}
	if code, werr := exitStatus(cmd, err); werr != nil || code != 0 || out.over {
		return RPCReply{}, ErrCurlFailed
	}
	return parseRPCReply(out.Bytes())
}

// parseRPCReply splits "<body>\n<code>\n<content type>".
func parseRPCReply(b []byte) (RPCReply, error) {
	i := bytes.LastIndexByte(b, '\n')
	if i < 0 {
		return RPCReply{}, ErrCurlFailed
	}
	j := bytes.LastIndexByte(b[:i], '\n')
	if j < 0 {
		return RPCReply{}, ErrCurlFailed
	}
	code, err := strconv.Atoi(string(b[j+1 : i]))
	if err != nil {
		return RPCReply{}, ErrCurlFailed
	}
	return RPCReply{HTTPCode: code, ContentType: strings.TrimSpace(string(b[i+1:])), Body: b[:j]}, nil
}

// limitedBuffer keeps at most max bytes and remembers an overflow. The
// buffer is a named field (not embedded) so exec's io.Copy cannot bypass
// Write through a promoted ReadFrom.
type limitedBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); len(p) > room {
		l.over = true
		if room > 0 {
			l.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (l *limitedBuffer) Bytes() []byte { return l.buf.Bytes() }
