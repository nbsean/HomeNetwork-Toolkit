package nezha

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Synthetic values only. The panel token canary is assembled at run time
// (repository content scan); the node UUID likewise.
var (
	testTok  = "nzp_" + "CANARYPAT0001abcdefgh"
	testURL  = "https" + "://panel.example.invalid"
	testUUID = "11111111-2222-4333-" + "8444-555555555555"
)

func nodeFields(name string) map[string]any {
	return map[string]any{"name": name, "region": "JP", "protocol": "vless-reality", "server": "198.51.100.9",
		"port": "443", "uuid": testUUID, "public_key": strings.Repeat("B", 43), "sni": "www.example.com"}
}

// exportDoc builds a valid export (nodes_sha256 over the canonical nodes).
func exportDoc(t testing.TB, id int, nodes ...map[string]any) []byte {
	t.Helper()
	canon, err := CanonicalJSON(nodes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canon)
	b, _ := json.Marshal(map[string]any{"schema": ExportSchema, "version": 1, "vps_id": id,
		"generated_at": "2026-11-29T00:00:00Z", "nodes": nodes, "nodes_sha256": hex.EncodeToString(sum[:])})
	return b
}

// panel is a synthetic MCP panel: per-tool reply builders.
type panel struct {
	whoami  map[string]any
	servers []map[string]any
	files   map[int][]byte
	fail    map[string]func(id int) platform.RPCReply
	calls   []string
	netErr  bool
}

func rpcOK(id int, sc any) platform.RPCReply {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
		"content": []any{map[string]any{"type": "text", "text": "x"}}, "structuredContent": sc}})
	return platform.RPCReply{HTTPCode: 200, ContentType: "application/json; charset=utf-8", Body: b}
}

func toolErr(id int) platform.RPCReply {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
		"content": []any{map[string]any{"type": "text", "text": "agent disabled file operations"}}, "isError": true}})
	return platform.RPCReply{HTTPCode: 200, ContentType: "application/json", Body: b}
}

func (p *panel) call(_ context.Context, url, tok string, body []byte) (platform.RPCReply, error) {
	if url != testURL+"/mcp" || tok != testTok {
		return platform.RPCReply{}, errors.New("bad endpoint")
	}
	var req struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name string         `json:"name"`
			Args map[string]any `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Method != "tools/call" || strings.ContainsAny(string(body), "\r\n") {
		return platform.RPCReply{}, errors.New("bad body")
	}
	p.calls = append(p.calls, req.Params.Name+":"+argID(req.Params.Args))
	if p.netErr {
		return platform.RPCReply{}, platform.ErrCurlFailed
	}
	if f := p.fail[req.Params.Name]; f != nil {
		return f(req.ID), nil
	}
	switch req.Params.Name {
	case "meta.whoami":
		return rpcOK(req.ID, p.whoami), nil
	case "server.list":
		return rpcOK(req.ID, map[string]any{"servers": p.servers, "count": len(p.servers)}), nil
	case "fs.read":
		id := int(req.Params.Args["server_id"].(float64))
		c, ok := p.files[id]
		if !ok || req.Params.Args["path"] != ExportPath {
			return toolErr(req.ID), nil
		}
		sum := sha256.Sum256(c)
		return rpcOK(req.ID, map[string]any{"content": string(c), "encoding": "utf8", "size": len(c), "sha256": hex.EncodeToString(sum[:])}), nil
	}
	return toolErr(req.ID), nil
}

func argID(a map[string]any) string {
	if v, ok := a["server_id"].(float64); ok {
		return strconv.Itoa(int(v))
	}
	return ""
}

func goodPanel(t testing.TB) *panel {
	return &panel{
		whoami:  map[string]any{"user_id": 1, "is_admin": false, "token_id": 2, "scopes": []string{"nezha:server:read", "nezha:inventory:read"}, "server_ids": []int{7, 8}},
		servers: []map[string]any{{"id": 7, "name": "a", "online": true}, {"id": 8, "name": "b", "online": true}, {"id": 9, "name": "c", "online": true}},
		files:   map[int][]byte{7: exportDoc(t, 7, nodeFields("jp1")), 8: exportDoc(t, 8, nodeFields("jp2"))},
	}
}

func pull(t *testing.T, etc string, p *panel, wl ...int) Outcome {
	t.Helper()
	return Pull(context.Background(), PullSpec{Etc: etc, URL: testURL, Token: testTok, Whitelist: wl, Call: p.call})
}

func TestPullOKWritesPrivateCache(t *testing.T) {
	etc := t.TempDir()
	p := goodPanel(t)
	o := pull(t, etc, p, 8, 7)
	if o.ResultCode != ResultOK || len(o.Warnings) != 0 {
		t.Fatalf("result %s warnings %v", o.ResultCode, o.Warnings)
	}
	for _, v := range o.State.VPS {
		if v.Status != StatusOnline || !v.ExportFresh || v.Export == nil || len(v.Export.NodesSHA256Prefix) != 12 {
			t.Fatalf("vps %+v", v)
		}
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{filepath.Join(etc, "cache"), CacheDir(etc), statePath(etc), ExportFile(etc, 7)} {
			fi, err := os.Lstat(path)
			want := os.FileMode(0o600)
			if fi != nil && fi.IsDir() {
				want = 0o700
			}
			if err != nil || fi.Mode().Perm() != want {
				t.Fatalf("%s mode %v err %v", path, fi, err)
			}
		}
	}
	b, _ := os.ReadFile(statePath(etc))
	if strings.Contains(string(b), "nzp_") || strings.Contains(string(b), testURL) || strings.Contains(string(b), testUUID) {
		t.Fatal("state.json carries a credential")
	}
}

func TestPullOnlyWhitelistAndReadOnlyTools(t *testing.T) {
	p := goodPanel(t)
	pull(t, t.TempDir(), p, 7)
	for _, c := range p.calls {
		name := strings.SplitN(c, ":", 2)[0]
		if !slices.Contains([]string{"meta.whoami", "server.list", "server.get", "fs.read"}, name) {
			t.Fatalf("non read-only tool called: %s", name)
		}
		if name == "fs.read" && c != "fs.read:7" {
			t.Fatalf("read outside the whitelist: %s", c)
		}
	}
	// a configured tool list can only narrow the closed set
	p2 := goodPanel(t)
	Pull(context.Background(), PullSpec{Etc: t.TempDir(), URL: testURL, Token: testTok, Whitelist: []int{7}, Tools: []string{"server.list", "fs.write"}, Call: p2.call})
	for _, c := range p2.calls {
		if !strings.HasPrefix(c, "server.list") {
			t.Fatalf("tool outside configured read-only list: %s", c)
		}
	}
}

func TestPullExcessiveScopeWarnsAndContinues(t *testing.T) {
	cases := []struct {
		who  map[string]any
		want []string
	}{
		{map[string]any{"is_admin": false, "scopes": []string{"nezha:server:*"}, "server_ids": []int{7}}, []string{WarnScopeExcessive}},
		{map[string]any{"is_admin": false, "scopes": []string{"nezha:*"}, "server_ids": []int{7}}, []string{WarnScopeExcessive}},
		{map[string]any{"is_admin": false, "scopes": []string{"nezha:server:read", "nezha:server:exec"}, "server_ids": []int{7}}, []string{WarnScopeExcessive}},
		{map[string]any{"is_admin": false, "scopes": []string{"nezha:server:write"}, "server_ids": []int{7}}, []string{WarnScopeExcessive}},
		{map[string]any{"is_admin": true, "scopes": []string{"nezha:server:read"}, "server_ids": []int{7}}, []string{WarnScopeExcessive}},
		{map[string]any{"is_admin": false, "scopes": []string{"nezha:server:read"}}, []string{WarnScopeUnbounded}},
		{map[string]any{"is_admin": false, "scopes": []string{"nezha:server:read"}, "server_ids": []int{8}}, []string{WarnNotVisible}},
	}
	for i, c := range cases {
		p := goodPanel(t)
		p.whoami = c.who
		o := pull(t, t.TempDir(), p, 7)
		var got []string
		for _, w := range o.Warnings {
			got = append(got, w.Code)
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") || o.ResultCode != ResultOK {
			t.Fatalf("case %d: warnings %v result %s", i, got, o.ResultCode)
		}
		if c.want[0] == WarnNotVisible && o.Warnings[0].VPSID != 7 {
			t.Fatalf("case %d: vps_id missing", i)
		}
		if !strings.Contains(WarningTokens(o.Warnings), c.want[0]) {
			t.Fatal("warning token")
		}
	}
}

// seedLKG pulls once successfully so later failures must keep the cache.
func seedLKG(t *testing.T) string {
	etc := t.TempDir()
	if o := pull(t, etc, goodPanel(t), 7); o.ResultCode != ResultOK {
		t.Fatal(o.ResultCode)
	}
	return etc
}

func assertUnknownKeepsLKG(t *testing.T, name string, o Outcome, etc string) {
	t.Helper()
	if o.ResultCode != ResultUnknown {
		t.Fatalf("%s: result %s", name, o.ResultCode)
	}
	for _, v := range o.State.VPS {
		if v.Status != StatusUnknown || v.Export == nil || v.LastOKAt == "" || v.ExportFresh {
			t.Fatalf("%s: vps %+v (must be unknown with LKG kept, never offline)", name, v)
		}
	}
	if _, reject, err := ReadExport(etc, 7); err != nil || reject != "" {
		t.Fatalf("%s: cached export lost", name)
	}
}

func TestPullFailuresAreUnknownAndKeepLKG(t *testing.T) {
	stream := func(id int) platform.RPCReply {
		return platform.RPCReply{HTTPCode: 200, ContentType: "text/event-stream", Body: []byte("event: message\ndata: {}\n\n")}
	}
	auth401 := func(id int) platform.RPCReply {
		return platform.RPCReply{HTTPCode: 401, ContentType: "application/json", Body: []byte(`{"jsonrpc":"2.0","error":{"code":-32001,"message":"missing or invalid API token"}}`)}
	}
	auth32001 := func(id int) platform.RPCReply {
		return platform.RPCReply{HTTPCode: 200, ContentType: "application/json", Body: []byte(`{"jsonrpc":"2.0","id":` + strconv.Itoa(id) + `,"error":{"code":-32001,"message":"x"}}`)}
	}
	garbage := func(id int) platform.RPCReply {
		return platform.RPCReply{HTTPCode: 200, ContentType: "application/json", Body: []byte("{not json")}
	}
	wrongID := func(id int) platform.RPCReply { return rpcOK(id+5, map[string]any{}) }
	html := func(id int) platform.RPCReply {
		return platform.RPCReply{HTTPCode: 200, ContentType: "text/html", Body: []byte("<html>")}
	}
	cases := map[string]map[string]func(int) platform.RPCReply{
		"sse_whoami": {"meta.whoami": stream}, "sse_fsread": {"fs.read": stream},
		"http401": {"meta.whoami": auth401}, "rpc_32001": {"fs.read": auth32001},
		"parse": {"fs.read": garbage}, "wrong_id": {"meta.whoami": wrongID}, "html": {"meta.whoami": html},
		"fs_disabled_iserror": {"fs.read": toolErr}, "scope_iserror": {"meta.whoami": toolErr},
	}
	for name, f := range cases {
		etc := seedLKG(t)
		p := goodPanel(t)
		p.fail = f
		assertUnknownKeepsLKG(t, name, pull(t, etc, p, 7), etc)
	}
	etc := seedLKG(t)
	p := goodPanel(t)
	p.netErr = true
	assertUnknownKeepsLKG(t, "network", pull(t, etc, p, 7), etc)
}

func TestPullServerListFailureKeepsReadingButNotOffline(t *testing.T) {
	etc := seedLKG(t)
	p := goodPanel(t)
	p.fail = map[string]func(int) platform.RPCReply{"server.list": toolErr}
	o := pull(t, etc, p, 7)
	v := o.State.VPS[0]
	if v.Status != StatusUnknown || !v.ExportFresh || o.ResultCode != ResultOK {
		t.Fatalf("vps %+v result %s", v, o.ResultCode)
	}
}

func TestPullOfflineOnlyWhenPanelSaysSo(t *testing.T) {
	etc := seedLKG(t)
	p := goodPanel(t)
	p.servers[0]["online"] = false
	o := pull(t, etc, p, 7, 8)
	if o.State.VPS[0].Status != StatusOffline || o.State.VPS[0].Export == nil || o.ResultCode != ResultPartial {
		t.Fatalf("offline vps %+v result %s", o.State.VPS[0], o.ResultCode)
	}
	for _, c := range p.calls {
		if c == "fs.read:7" {
			t.Fatal("offline server must not be read")
		}
	}
	p2 := goodPanel(t)
	o = pull(t, t.TempDir(), p2, 42)
	if o.State.VPS[0].Status != StatusUnknown || o.State.VPS[0].Reason != "not_listed" || o.ResultCode != ResultUnknown {
		t.Fatalf("unlisted vps %+v", o.State.VPS[0])
	}
}

func TestPullRejectedExportKeepsLKG(t *testing.T) {
	etc := seedLKG(t)
	p := goodPanel(t)
	p.files[7] = []byte(`{"schema":"homenet.node-export"}`)
	o := pull(t, etc, p, 7)
	v := o.State.VPS[0]
	if v.Reject != RejectSchema || v.Status != StatusOnline || v.ExportFresh || v.Export == nil || o.ResultCode != ResultUnknown {
		t.Fatalf("vps %+v", v)
	}
	if _, reject, err := ReadExport(etc, 7); err != nil || reject != "" {
		t.Fatal("cached export replaced by a rejected one")
	}
}

func TestPullBadPanelURLIsUnknown(t *testing.T) {
	p := goodPanel(t)
	o := Pull(context.Background(), PullSpec{Etc: t.TempDir(), URL: "https" + "://x.example.invalid/?q=1", Token: testTok, Whitelist: []int{7}, Call: p.call})
	if o.ResultCode != ResultUnknown || len(p.calls) != 0 {
		t.Fatal("bad panel url")
	}
}

func TestPullTransportIntegrityAndSize(t *testing.T) {
	p := goodPanel(t)
	p.fail = map[string]func(int) platform.RPCReply{"fs.read": func(id int) platform.RPCReply {
		return rpcOK(id, map[string]any{"content": "{}", "encoding": "utf8", "size": 2, "sha256": strings.Repeat("0", 64)})
	}}
	if o := pull(t, t.TempDir(), p, 7); o.State.VPS[0].Reason != "fs_read_"+RejectTransport {
		t.Fatalf("sha mismatch: %+v", o.State.VPS[0])
	}
	p.fail = map[string]func(int) platform.RPCReply{"fs.read": func(id int) platform.RPCReply {
		return rpcOK(id, map[string]any{"content": "{}", "encoding": "utf8", "size": 2, "truncated": true})
	}}
	if o := pull(t, t.TempDir(), p, 7); o.State.VPS[0].Reason != "fs_read_"+RejectTooLarge {
		t.Fatalf("truncated: %+v", o.State.VPS[0])
	}
}

func TestParseExportRejectsWholeFile(t *testing.T) {
	good := exportDoc(t, 7, nodeFields("jp1"), nodeFields("jp2"))
	if e, r := ParseExport(good, 7); r != "" || len(e.Nodes) != 2 {
		t.Fatalf("good export rejected: %s", r)
	}
	huge := append([]byte(nil), good...)
	huge = append(huge[:len(huge)-1], []byte(`,"pad":"`+strings.Repeat("x", MaxExportBytes)+`"}`)...)
	anytls := nodeFields("jp3")
	anytls["protocol"], anytls["password"] = "anytls", "pw"
	delete(anytls, "uuid")
	delete(anytls, "public_key")
	socks := nodeFields("jp4")
	socks["protocol"] = "socks"
	withKey := nodeFields("jp5")
	withKey["private_key"] = strings.Repeat("C", 43)
	pem := nodeFields("jp6")
	pem["sni"] = "-----BEGIN " + "CERTIFICATE-----"
	acme := nodeFields("jp7")
	acme["acme_account"] = "x"
	cases := map[string]struct {
		raw  []byte
		want string
	}{
		"too_large":    {huge, RejectTooLarge},
		"protocol":     {exportDoc(t, 7, socks), RejectProtocol},
		"private_key":  {exportDoc(t, 7, withKey), RejectPrivate},
		"certificate":  {exportDoc(t, 7, pem), RejectPrivate},
		"acme":         {exportDoc(t, 7, acme), RejectPrivate},
		"vps_mismatch": {exportDoc(t, 8, nodeFields("jp1")), RejectVPS},
		"unknown_key":  {[]byte(strings.Replace(string(good), `"schema":`, `"extra":1,"schema":`, 1)), RejectSchema},
		"dup_name":     {exportDoc(t, 7, nodeFields("jp1"), nodeFields("jp1")), RejectSchema},
		"bad_field":    {exportDoc(t, 7, map[string]any{"name": "jp1", "region": "JP", "protocol": "vless-reality", "server": "x y"}), RejectSchema},
		"empty":        {exportDoc(t, 7), RejectSchema},
	}
	for name, c := range cases {
		if _, r := ParseExport(c.raw, 7); r != c.want {
			t.Errorf("%s: got %q want %q", name, r, c.want)
		}
	}
	// checksum mismatch: valid structure, wrong digest
	var m map[string]any
	json.Unmarshal(good, &m)
	m["nodes_sha256"] = strings.Repeat("a", 64)
	b, _ := json.Marshal(m)
	if _, r := ParseExport(b, 7); r != RejectChecksum {
		t.Fatalf("checksum: %q", r)
	}
	if _, r := ParseExport(exportDoc(t, 7, anytls), 7); r != "" {
		t.Fatalf("anytls rejected: %q", r)
	}
}

const testPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func hy2Node(name string) map[string]any {
	return map[string]any{"name": name, "region": "JP", "protocol": "hysteria2", "server": "198.51.100.9",
		"port": "8443", "password": "SynthHy2Pw-0001", "fingerprint": testPin, "sni": "www.example.com"}
}

// v1.3 B2: the deploy-node.sh vless-ws-tls node (the exact key set it
// writes) parses, plans and imports as a vault node; a TLS bypass, a flow
// or a bad transport rejects the whole file.
func TestParseExportVLESSWSTLS(t *testing.T) {
	ws := func() map[string]any {
		return map[string]any{"name": "jp3", "region": "JP", "protocol": "vless-ws-tls", "server": "edge.example.net", "port": "443",
			"uuid": strings.Join([]string{"0a1b2c3d", "4e5f", "4a6b", "8c7d", "9e0f1a2b3c4d"}, "-"), "host": "edge.example.net", "path": "/edge-a1", "transport": "ws", "fingerprint": "chrome"}
	}
	e, r := ParseExport(exportDoc(t, 7, nodeFields("jp1"), hy2Node("jp2"), ws()), 7)
	if r != "" || len(e.Nodes) != 3 || e.Nodes[2].Fields["path"] != "/edge-a1" {
		t.Fatalf("vless-ws-tls export: %q", r)
	}
	pl, ok := Plan(e, []string{"jp3"})
	if c := pl[0].Cred(); !ok || c.Fields["transport"] != "ws" || c.Fields["host"] != "edge.example.net" {
		t.Fatalf("plan %+v", pl)
	}
	for k, v := range map[string]string{"skip-cert-verify": "true", "flow": "xtls-rprx-vision", "transport": "grpc", "path": "edge"} {
		n := ws()
		n[k] = v
		if _, r := ParseExport(exportDoc(t, 7, n), 7); r != RejectSchema {
			t.Errorf("%s=%s: got %q", k, v, r)
		}
	}
}

// A hysteria2 export is accepted only with its closed field set: a TLS
// bypass, obfuscation or a non-canonical pin rejects the whole file.
func TestParseExportRejectsInvalidHysteria2(t *testing.T) {
	if e, r := ParseExport(exportDoc(t, 7, hy2Node("jp1")), 7); r != "" || e.Nodes[0].Fields["fingerprint"] != testPin {
		t.Fatalf("hysteria2 export rejected: %q", r)
	}
	for k, v := range map[string]string{"skip-cert-verify": "true", "insecure": "1", "obfs": "salamander", "obfs-password": "x",
		"fingerprint": strings.ToUpper(testPin), "up": "0"} {
		n := hy2Node("jp1")
		n[k] = v
		if _, r := ParseExport(exportDoc(t, 7, n), 7); r != RejectSchema {
			t.Errorf("%s=%s: got %q", k, v, r)
		}
	}
}

func TestNodeURIHysteria2EscapesAndNeverInsecure(t *testing.T) {
	n := Node{Name: "jp 1#x", Region: "JP", Fields: map[string]string{"protocol": "hysteria2", "server": "198.51.100.9", "port": "8443",
		"password": "a@b:c/d?e#f%g h+i&j=k", "fingerprint": testPin, "sni": "www.example.com"}}
	got, ok := NodeURI(n)
	want := "hysteria2" + "://a%40b%3Ac%2Fd%3Fe%23f%25g%20h%2Bi%26j%3Dk@198.51.100.9:8443/?pinSHA256=" + testPin + "&sni=www.example.com#jp%201%23x"
	if !ok || got != want {
		t.Fatalf("uri:\n got %s\nwant %s", got, want)
	}
	u, err := url.Parse(got)
	if err != nil || u.User.Username() != n.Fields["password"] || u.Fragment != n.Name || u.Query().Get("pinSHA256") != testPin || u.Port() != "8443" {
		t.Fatalf("uri does not round-trip: %v %+v", err, u)
	}
	for _, bad := range []string{"insecure", "obfs", "skip", "up=", "down="} {
		if strings.Contains(got, bad) {
			t.Fatalf("uri carries %s: %s", bad, got)
		}
	}
	delete(n.Fields, "sni")
	n.Fields["server"] = "2001:db8::1"
	if got, _ := NodeURI(n); !strings.Contains(got, "@[2001:db8::1]:8443/?pinSHA256="+testPin+"#") {
		t.Fatalf("ipv6 / no sni: %s", got)
	}
	n.Fields["protocol"] = "vless-reality"
	if _, ok := NodeURI(n); ok {
		t.Fatal("only hysteria2 has a node URI")
	}
}

// Review P2-3: a zoned link-local IPv6 server (fe80::1%eth0) is rejected
// by the vault (and so by the export parser); NodeURI never sees one and
// every URI it builds parses back with net/url.
func TestRejectsZonedIPv6ServerNoBrokenURI(t *testing.T) {
	for _, s := range []string{"fe80::1%eth0", "fe80::1%25eth0", "[fe80::1]", "2001:db8::1%1"} {
		n := hy2Node("jp1")
		n["server"] = s
		if _, r := ParseExport(exportDoc(t, 7, n), 7); r != RejectSchema {
			t.Errorf("server %q: got %q", s, r)
		}
	}
	for _, s := range []string{"198.51.100.9", "2001:db8::1", "fe80::1", "hy2.example.com"} {
		n := hy2Node("jp1")
		n["server"] = s
		e, r := ParseExport(exportDoc(t, 7, n), 7)
		if r != "" {
			t.Fatalf("server %q rejected: %q", s, r)
		}
		u, _ := NodeURI(e.Nodes[0])
		p, err := url.Parse(u)
		if err != nil || p.Hostname() != s || p.Port() != "8443" {
			t.Fatalf("%q -> %q: %v", s, u, err)
		}
	}
}

func TestCanonicalJSONIsSortedCompact(t *testing.T) {
	b, _ := CanonicalJSON([]map[string]string{{"z": "1", "a": "<&>"}})
	if string(b) != `[{"a":"<&>","z":"1"}]` {
		t.Fatalf("%s", b)
	}
}

func TestCacheRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics are Linux-only here")
	}
	etc := t.TempDir()
	other := t.TempDir()
	os.MkdirAll(filepath.Join(etc, "cache"), 0o700)
	if err := os.Symlink(other, CacheDir(etc)); err != nil {
		t.Fatal(err)
	}
	o := pull(t, etc, goodPanel(t), 7)
	if o.ResultCode != ResultUnknown || o.Reason != "cache_write" {
		t.Fatalf("symlinked cache dir accepted: %s %s", o.ResultCode, o.Reason)
	}
	if ents, _ := os.ReadDir(other); len(ents) != 0 {
		t.Fatal("wrote through the symlink")
	}
	etc2 := seedLKG(t)
	os.Remove(statePath(etc2))
	os.Symlink(filepath.Join(other, "x"), statePath(etc2))
	if _, err := LoadState(etc2); err == nil {
		t.Fatal("symlinked state.json read")
	}
}

func TestPlanAndMerge(t *testing.T) {
	e, _ := ParseExport(exportDoc(t, 7, nodeFields("jp1"), nodeFields("jp2")), 7)
	if _, ok := Plan(e, []string{"nope"}); ok {
		t.Fatal("unknown node planned")
	}
	pl, ok := Plan(e, []string{"jp2"})
	if !ok || len(pl) != 1 || pl[0].ID != NodeID(7, "jp2") || len(pl[0].ID) != 12 {
		t.Fatalf("plan %+v", pl)
	}
	doc := map[string]any{"self_nodes": []any{map[string]any{"id": "n1"}, map[string]any{"id": pl[0].ID, "region": "HK"}}}
	out := MergeSelfNodes(doc, pl)
	nodes := out["self_nodes"].([]any)
	if len(nodes) != 2 || nodes[1].(map[string]any)["region"] != "JP" || len(doc["self_nodes"].([]any)) != 2 {
		t.Fatalf("merge %v", nodes)
	}
	// v2.3.2: importing again keeps what the operator set on the router
	doc2 := map[string]any{"self_nodes": []any{map[string]any{"id": pl[0].ID, "region": "HK", "node_ref": "old",
		"mode": "relay", "via": map[string]any{"airport": "s1"}, "label": "Tokyo backup"}}}
	got := MergeSelfNodes(doc2, pl)["self_nodes"].([]any)[0].(map[string]any)
	if got["mode"] != "relay" || got["label"] != "Tokyo backup" || got["via"].(map[string]any)["airport"] != "s1" ||
		got["region"] != "JP" || got["node_ref"] != pl[0].ID {
		t.Fatalf("re-import %v", got)
	}
	// a new node still gets the defaults
	fresh := MergeSelfNodes(map[string]any{}, pl)["self_nodes"].([]any)[0].(map[string]any)
	if fresh["mode"] != "direct" || fresh["via"] != nil || fresh["label"] != "jp2" {
		t.Fatalf("new node %v", fresh)
	}
}

func TestToolRequestIsSingleLine(t *testing.T) {
	send := rpcSender(func(b []byte) (platform.RPCReply, error) {
		if strings.ContainsAny(string(b), "\r\n") || !json.Valid(b) {
			t.Fatalf("%s", b)
		}
		return rpcOK(3, map[string]any{}), nil
	})
	if err := send.tool(3, "fs.read", map[string]any{"path": ExportPath}, &fsReadResult{}); err != nil {
		t.Fatal(err)
	}
}

// notFound is the agent's fs.read answer for a missing path (sanitizeFsError, fs.ErrNotExist).
func notFound(id int) platform.RPCReply {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
		"content": []any{map[string]any{"type": "text", "text": "file or directory does not exist"}}, "isError": true}})
	return platform.RPCReply{HTTPCode: 200, ContentType: "application/json", Body: b}
}

// v2.3.1: the VPS deletes nodes.v1.json with its last node. A missing export
// is "no node" (online, export cleared from state and cache), never a stale
// importable copy; any other tool error still keeps the last-known-good copy.
func TestPullMissingExportClearsCache(t *testing.T) {
	etc := seedLKG(t)
	p := goodPanel(t)
	p.fail = map[string]func(int) platform.RPCReply{"fs.read": notFound}
	o := pull(t, etc, p, 7)
	v := o.State.VPS[0]
	if o.ResultCode != ResultOK || v.Status != StatusOnline || v.Export != nil || !v.ExportFresh || v.Reason != "" || v.LastOKAt == "" {
		t.Fatalf("result %s vps %+v", o.ResultCode, v)
	}
	if _, err := os.Stat(ExportFile(etc, 7)); !os.IsNotExist(err) {
		t.Fatalf("cached export kept: %v", err)
	}
	st, err := LoadState(etc)
	if err != nil || st.VPS[0].Export != nil {
		t.Fatalf("state.json still lists the export: %v", err)
	}
	// a later pull with the file back imports it again
	if o := pull(t, etc, goodPanel(t), 7); o.ResultCode != ResultOK || o.State.VPS[0].Export == nil {
		t.Fatalf("re-pull %s", o.ResultCode)
	}
	// a different isError text is not "missing": LKG kept, unknown
	etc2 := seedLKG(t)
	p2 := goodPanel(t)
	p2.fail = map[string]func(int) platform.RPCReply{"fs.read": func(id int) platform.RPCReply {
		r := notFound(id)
		r.Body = []byte(strings.Replace(string(r.Body), "does not exist", "permission denied", 1))
		return r
	}}
	assertUnknownKeepsLKG(t, "permission", pull(t, etc2, p2, 7), etc2)
}
