package nezha

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// homenet.node-export v1 (docs/nezha-export.md). The VPS side writes it to
// ExportPath (the path the legacy one-click deploy wrote); this side reads
// it through fs.read only. Anything outside the closed schema, any private
// key, ACME or certificate material, a non-whitelisted protocol or a
// nodes_sha256 mismatch rejects the whole file.

const (
	// ExportPath is the fixed VPS-side export file.
	ExportPath = "/etc/homenet-export/nodes.v1.json"
	// ExportSchema is the schema name of the export document.
	ExportSchema = "homenet.node-export"
	// MaxExportBytes caps the export file.
	MaxExportBytes = 64 << 10
	// MaxExportNodes caps the nodes of one export.
	MaxExportNodes = 16
)

// Rejection reasons (closed set, never carries file content).
const (
	RejectTooLarge  = "too_large"
	RejectPrivate   = "private_material"
	RejectSchema    = "schema"
	RejectProtocol  = "protocol"
	RejectChecksum  = "sha256_mismatch"
	RejectVPS       = "vps_mismatch"
	RejectTransport = "transport_integrity"
)

var reNodeName = regexp.MustCompile(`^[a-z0-9_]{1,24}$`)

// privateMarkers: any hit anywhere in the raw file rejects it.
var privateMarkers = []string{"-----begin", "private", "privkey", "acme", "certificate", "fullchain", `"cert`, `"key"`}

// Node is one candidate node (Fields are vault node fields).
type Node struct {
	Name, Region string
	Fields       map[string]string
}

// Export is a validated export document.
type Export struct {
	VPSID       int
	GeneratedAt string
	Nodes       []Node
	SHA256      string
}

// ParseExport validates raw for vpsID; reason is "" on success.
func ParseExport(raw []byte, vpsID int) (Export, string) {
	if len(raw) > MaxExportBytes {
		return Export{}, RejectTooLarge
	}
	low := strings.ToLower(string(raw))
	for _, m := range privateMarkers {
		if strings.Contains(low, m) {
			return Export{}, RejectPrivate
		}
	}
	for _, c := range raw {
		if c >= 0x7f || (c < 0x20 && c != '\n' && c != '\t' && c != '\r') {
			return Export{}, RejectSchema
		}
	}
	v, err := intent.DecodeJSON(raw)
	m, _ := v.(map[string]any)
	if err != nil || m == nil || !closedKeys(m, "schema", "version", "vps_id", "generated_at", "nodes", "nodes_sha256") {
		return Export{}, RejectSchema
	}
	id, _ := strconv.Atoi(jsonNum(m["vps_id"]))
	gen, _ := m["generated_at"].(string)
	sum, _ := m["nodes_sha256"].(string)
	if m["schema"] != ExportSchema || jsonNum(m["version"]) != "1" || len(gen) == 0 || len(gen) > 32 || len(sum) != 64 {
		return Export{}, RejectSchema
	}
	if id != vpsID {
		return Export{}, RejectVPS
	}
	nodes, canon, reason := parseNodes(m["nodes"])
	if reason != "" {
		return Export{}, reason
	}
	got := sha256.Sum256(canon)
	if hex.EncodeToString(got[:]) != sum {
		return Export{}, RejectChecksum
	}
	return Export{VPSID: id, GeneratedAt: gen, Nodes: nodes, SHA256: sum}, ""
}

// parseNodes validates the nodes array and returns its canonical form.
func parseNodes(x any) ([]Node, []byte, string) {
	arr, ok := x.([]any)
	if !ok || len(arr) == 0 || len(arr) > MaxExportNodes {
		return nil, nil, RejectSchema
	}
	var out []Node
	var canon []map[string]string
	seen := map[string]bool{}
	for _, it := range arr {
		n, flat, reason := parseNode(it)
		if reason != "" {
			return nil, nil, reason
		}
		if seen[n.Name] {
			return nil, nil, RejectSchema
		}
		seen[n.Name] = true
		out, canon = append(out, n), append(canon, flat)
	}
	b, err := CanonicalJSON(canon)
	if err != nil {
		return nil, nil, RejectSchema
	}
	return out, b, ""
}

func parseNode(x any) (Node, map[string]string, string) {
	obj, ok := x.(map[string]any)
	if !ok {
		return Node{}, nil, RejectSchema
	}
	flat := map[string]string{}
	for k, v := range obj {
		s, isStr := v.(string)
		if !isStr || s == "" || strings.TrimSpace(s) != s {
			return Node{}, nil, RejectSchema
		}
		flat[k] = s
	}
	proto := flat["protocol"]
	if !slices.Contains(vault.NodeProtocols, proto) {
		return Node{}, nil, RejectProtocol
	}
	name, region := flat["name"], flat["region"]
	if !reNodeName.MatchString(name) || !slices.Contains(intent.Regions, region) {
		return Node{}, nil, RejectSchema
	}
	fields := map[string]string{}
	for k, v := range flat {
		if k != "name" && k != "region" {
			fields[k] = v
		}
	}
	c, errs := vault.Validate(vault.TypeNode, nil, fields)
	if len(errs) > 0 {
		return Node{}, nil, RejectSchema
	}
	return Node{Name: name, Region: region, Fields: c.Fields}, flat, ""
}

// NodeURI is the client share URI of one validated self node. Only
// hysteria2 has one (ok=false otherwise):
//
//	hysteria2://<pw>@<host>:<port>/?pinSHA256=<fingerprint>[&sni=<sni>]#<name>
//
// pinSHA256 is the official Hysteria 2 URI parameter (hex SHA-256 of the
// leaf certificate; the vault only stores 64 lowercase hex digits). The
// password and the name are percent-encoded (space as %20, never '+').
// insecure, obfs and bandwidth are never written. The scheme is joined at
// run time so no proxy URI literal lives in the source tree.
func NodeURI(n Node) (string, bool) {
	f := n.Fields
	if f["protocol"] != "hysteria2" || f["password"] == "" || f["fingerprint"] == "" {
		return "", false
	}
	host := f["server"]
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		host = "[" + host + "]"
	}
	u := f["protocol"] + ":" + "//" + uriEscape(f["password"]) + "@" + host + ":" + f["port"] + "/?pinSHA256=" + f["fingerprint"]
	if f["sni"] != "" {
		u += "&sni=" + uriEscape(f["sni"])
	}
	return u + "#" + uriEscape(n.Name), true
}

// uriEscape percent-encodes everything but RFC 3986 unreserved bytes.
func uriEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// CanonicalJSON is the nodes_sha256 input: compact JSON, object keys in
// byte order, no HTML escaping, no trailing newline.
func CanonicalJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

func closedKeys(m map[string]any, keys ...string) bool {
	if len(m) != len(keys) {
		return false
	}
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	sort.Strings(keys)
	for i := range ks {
		if ks[i] != keys[i] {
			return false
		}
	}
	return true
}

func jsonNum(x any) string {
	if n, ok := x.(json.Number); ok {
		return n.String()
	}
	return ""
}
