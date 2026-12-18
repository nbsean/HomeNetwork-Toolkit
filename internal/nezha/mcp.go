// Package nezha is the Nezha V2 MCP read side: JSON-RPC envelopes for the
// four read-only tools, the meta.whoami scope check, the homenet.node-export
// v1 validator and the last-known-good cache under
// $HOMENET_ETC/cache/nezha. It must never import txn (compile-time rule in
// cmd/homenet/arch_test.go) and never writes outside its cache directory.
//
// Upstream behaviour this package binds to was checked against the Nezha
// V2 sources (read-only, 2026-11-29):
//   - nezhahq/nezha master@6a41a98337450ee8eb98e6788a20c03041731af5
//     (release v2.8.3): cmd/dashboard/controller/controller.go:77
//     `r.POST("/mcp", mcpOriginGuard(), mcpOAuthAccessAuth,
//     apiTokenAuthMiddleware(), mcpEndpoint)`; GET/DELETE /mcp return 405
//     (:81-82). mcp.go mcpEndpoint answers every request with a single
//     JSON-RPC document (c.JSON); its package comment states only the POST
//     half of Streamable HTTP is served, without SSE. A missing or invalid
//     token is HTTP 401 + JSON-RPC error -32001; a missing scope is a
//     tools/call result with isError=true (handleToolsCall). mcp_origin.go
//     lets a request without an Origin header (curl) through.
//   - Tool names are registered in init() by registerMCPTool:
//     "meta.whoami" (mcp_tools_meta.go, no scope), "server.list"
//     (mcp_tools_server.go, nezha:inventory:read), "server.get"
//     (nezha:server:read), "fs.read" (mcp_tools_fs.go, nezha:server:read);
//     mcpToolAnnotations marks them readOnlyHint.
//   - meta.whoami returns {user_id, is_admin, token_id, token_name,
//     scopes[], server_ids[]}; scopes are nezha:{resource}:{verb} with
//     "nezha:*" and "nezha:<resource>:*" wildcards (model/api_token.go
//     scopeMatches); empty server_ids means every server the user owns.
//   - nezhahq/agent main@317ad806ccaf23ba11fc97b56d69f764ee7907a3
//     (release v2.5.0): cmd/agent/mcp_handlers.go
//     handleFsReadTaskWithConfig needs an absolute path to a regular file,
//     does not follow symlinks, reads at most 1 MiB and has no path
//     allow-list; disable_command_execute also disables file operations
//     ("agent disabled file operations"), which arrives as isError=true.
package nezha

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Caller is the transport seam (platform.CurlJSONRPC in production).
type Caller func(ctx context.Context, url, token string, body []byte) (platform.RPCReply, error)

// Failure classes of one call; every one of them makes a status unknown.
const (
	FailTransport = "transport"
	FailAuth      = "auth"
	FailHTTP      = "http_status"
	FailStream    = "event_stream"
	FailParse     = "parse"
	FailRPC       = "rpc_error"
	FailTool      = "tool_error"
	// FailNotFound (v2.3.1): fs.read of a path that does not exist. The
	// agent answers isError with the fixed, sanitised text agentNotFound
	// (nezhahq/agent cmd/agent/mcp_error_sanitize.go sanitizeFsError,
	// fs.ErrNotExist); every other tool error stays FailTool.
	FailNotFound = "not_found"
)

// agentNotFound is the agent's text for fs.ErrNotExist.
const agentNotFound = "file or directory does not exist"

// callFailure is a classified call error (never carries reply text).
type callFailure struct{ class string }

func (f *callFailure) Error() string { return "mcp " + f.class }

func fail(c string) error { return &callFailure{c} }

// FailClass returns the failure class of err ("" when nil).
func FailClass(err error) string {
	if f, ok := err.(*callFailure); ok {
		return f.class
	}
	if err != nil {
		return FailTransport
	}
	return ""
}

// isStream reports an SSE / event-stream reply (never waited on).
func isStream(r platform.RPCReply) bool {
	b := bytes.TrimSpace(r.Body)
	return strings.Contains(strings.ToLower(r.ContentType), "text/event-stream") ||
		bytes.HasPrefix(b, []byte("event:")) || bytes.HasPrefix(b, []byte("data:")) || bytes.HasPrefix(b, []byte("id:"))
}

// Each caller binds its own transport and credentials. Only the JSON-RPC
// envelope, response validation and failure classes are shared.
type rpcSender func(body []byte) (platform.RPCReply, error)

func (send rpcSender) request(id int, method string, params map[string]any) (json.RawMessage, error) {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, fail(FailParse)
	}
	reply, err := send(body)
	if err != nil {
		return nil, fail(FailTransport)
	}
	return parseResult(reply, id)
}

func (send rpcSender) tool(id int, name string, args map[string]any, out any) error {
	if args == nil {
		args = map[string]any{}
	}
	raw, err := send.request(id, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return err
	}
	sc, err := toolResult(raw)
	if err != nil {
		return err
	}
	if json.Unmarshal(sc, out) != nil {
		return fail(FailParse)
	}
	return nil
}

// client issues the calls of one pull.
type client struct {
	call     Caller
	url, tok string
	tools    map[string]bool
	next     int
}

// tool calls one allowed read-only tool and decodes structuredContent.
func (c *client) tool(ctx context.Context, name string, args map[string]any, out any) error {
	if !c.tools[name] {
		return fail(FailTool)
	}
	c.next++
	send := rpcSender(func(body []byte) (platform.RPCReply, error) {
		return c.call(ctx, c.url, c.tok, body)
	})
	return send.tool(c.next, name, args, out)
}

type toolCall func(context.Context, string, map[string]any, any) error

// readRemote requests one byte beyond the file's limit to detect truncation.
// Use the caller's tool entry point so read-only policy remains in force.
func readRemote(ctx context.Context, tool toolCall, id int, path string, limit int) ([]byte, string) {
	var r fsReadResult
	args := map[string]any{"server_id": id, "path": path, "length": limit + 1, "encoding": "utf8"}
	if err := tool(ctx, "fs.read", args, &r); err != nil {
		return nil, "fs_read_" + FailClass(err)
	}
	return checkRead(r)
}

// allowedTools is the configured tool list intersected with the read-only
// closed set (an empty configuration means all four). Nothing outside
// intent.DefaultNezhaTools can ever be called.
func allowedTools(cfg []string) map[string]bool {
	out := map[string]bool{}
	for _, t := range intent.DefaultNezhaTools {
		if len(cfg) == 0 || slices.Contains(cfg, t) {
			out[t] = true
		}
	}
	return out
}
