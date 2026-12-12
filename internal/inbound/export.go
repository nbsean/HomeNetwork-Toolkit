package inbound

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Client export (inbound_export / inbound_rotate). Every view is built from
// the client fields only: the Reality public key is derived from the
// stored private key on each call and no server private key (Reality
// private key, cert_ref key) is ever part of a view. ServerSecrets lists
// those values so the caller can prove their absence.

// ErrEndpoint reports a missing or invalid export host / port.
var ErrEndpoint = errors.New("inbound_endpoint")

// ClientFields derives the client view of stored credential fields: the
// table fields minus private_key, plus the derived Reality public key and
// flow.
func ClientFields(f map[string]string) (map[string]string, error) {
	p := protoOf(f["protocol"])
	if p == nil {
		return nil, ErrProtocol
	}
	c := map[string]string{"protocol": p.name}
	for _, k := range p.fields {
		if f[k] == "" {
			return nil, ErrCred
		}
		if k != "private_key" {
			c[k] = f[k]
		}
	}
	if f["private_key"] != "" {
		pub, err := RealityPublic(f["private_key"])
		if err != nil {
			return nil, err
		}
		c["public_key"], c["flow"] = pub, realityFlow
	}
	return c, nil
}

// ServerSecrets are the stored server-only values of a listener (never in
// any export): the Reality private key and the cert_ref private key with
// each of its base64 body lines.
func ServerSecrets(l Listener, st *vault.Store) []string {
	var out []string
	if c, ok := st.Cred(l.CredRef); ok && c.Fields["private_key"] != "" {
		out = append(out, c.Fields["private_key"])
	}
	if c, ok := st.Cred(l.CertRef); ok && c.Fields["key"] != "" {
		out = append(out, c.Fields["key"])
		for _, ln := range strings.Split(c.Fields["key"], "\n") {
			if ln = strings.TrimSpace(ln); len(ln) >= 16 && !strings.HasPrefix(ln, "-----") {
				out = append(out, ln)
			}
		}
	}
	return out
}

// Target is where the client connects.
type Target struct {
	Host string
	Port int
}

// ResolveTarget picks the export host and port: the override first, then
// the endpoint_ref credential (host, external_port), then the listener
// port. overrideHost / overridePort are "" / 0 when not given.
func ResolveTarget(l Listener, st *vault.Store, overrideHost string, overridePort int) (Target, error) {
	t := Target{Port: l.Port}
	if c, ok := st.Cred(l.EndpointRef); ok && c.Type == vault.TypeEndpoint {
		t.Host = c.Fields["host"]
		if p, err := strconv.Atoi(c.Fields["external_port"]); err == nil {
			t.Port = p
		}
	}
	if overrideHost != "" {
		t.Host = overrideHost
	}
	if overridePort != 0 {
		t.Port = overridePort
	}
	if t.Host == "" || vault.HasControl(t.Host) || !vault.ValidHost(t.Host) || t.Port < 1 || t.Port > 65535 {
		return Target{}, ErrEndpoint
	}
	return t, nil
}

const ClientProbe = "https://www.baidu.com/"

// Bundle is the export_bundle of one listener.
type Bundle struct {
	ProbeURL string            `json:"probe_url"`
	URI      string            `json:"uri"`
	Node     string            `json:"clash_node_yaml"`
	Portable string            `json:"clash_portable_yaml"`
	Client   map[string]string `json:"client_json"`
	Notice   string            `json:"notice"`
	Listener string            `json:"listener_id"`
	Mode     string            `json:"mode"`
}

// Export builds the four views for listener l from one value map.
func Export(l Listener, st *vault.Store, t Target) (Bundle, error) {
	f, err := Cred(l, st)
	if err != nil {
		return Bundle{}, err
	}
	c, err := ClientFields(f)
	if err != nil {
		return Bundle{}, err
	}
	p := protoOf(l.Protocol)
	c["name"], c["server"], c["port"] = "HomeNet-"+l.ID, t.Host, strconv.Itoa(t.Port)
	switch _, ipErr := netip.ParseAddr(t.Host); {
	case l.Protocol == "vless-reality":
		c["sni"] = l.SNI[0]
	case (l.Protocol == "anytls" || l.Protocol == "trojan") && ipErr != nil:
		c["sni"] = t.Host
	}
	v := map[string]string{"type": p.ntype, "hp": hostPort(t)}
	for k, x := range c {
		v[k] = x
	}
	node := expand(nodeHead+p.node, v, nil)
	u := p.scheme + ":" + "//" + expand(p.u, v, nil)
	if c["sni"] == "" {
		u = strings.Replace(strings.Replace(u, "&sni=", "", 1), "?sni=", "", 1)
	}
	return Bundle{URI: u, Node: "proxies:\n" + node, Portable: expand(portableTpl, map[string]string{"name": c["name"]}, nil) + "proxies:\n" + node,
		Client: c, Notice: Notice, Listener: l.ID, Mode: l.Route, ProbeURL: ClientProbe}, nil
}

func hostPort(t Target) string {
	h := t.Host
	if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
		h = "[" + h + "]"
	}
	return h + ":" + strconv.Itoa(t.Port)
}

// portableTpl is a complete client config with two modes switched in one
// place: group 🇨🇳 国内流量 = DIRECT is 「国内直连-其余回家」, = 🏠 回家 is
// 「全局回家」. It uses no rule-provider (inline rules and GEOIP only);
// the node list is appended after it.
const portableTpl = "# HomeNet 外部回连便携配置：在「🇨🇳 国内流量」中选择 DIRECT = 国内直连-其余回家，选择「🏠 回家」= 全局回家。\n" +
	"# " + Notice + "\n" +
	"mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: warning\nipv6: true\n" +
	"proxy-groups:\n  - name: \"🏠 回家\"\n    type: select\n    proxies:\n      - {name}\n" +
	"  - name: \"🇨🇳 国内流量\"\n    type: select\n    proxies:\n      - \"DIRECT\"\n      - \"🏠 回家\"\n" +
	"rules:\n  - \"DOMAIN-SUFFIX,cn,🇨🇳 国内流量\"\n  - \"GEOIP,CN,🇨🇳 国内流量\"\n  - \"MATCH,🏠 回家\"\n"

// RotateClient is the one_time_client / client.json body after a rotate.
func RotateClient(ref string, f map[string]string) (map[string]string, error) {
	c, err := ClientFields(f)
	if err != nil {
		return nil, err
	}
	c["ref"], c["notice"] = ref, Notice
	return c, nil
}

// HasPrivate reports a PEM private key marker or any server secret in s.
func HasPrivate(s string, secrets []string) bool {
	if strings.Contains(strings.ToUpper(s), "PRIVATE KEY") {
		return true
	}
	for _, x := range secrets {
		if x == "" {
			continue
		}
		if strings.Contains(s, x) {
			return true
		}
		if b, err := base64.RawURLEncoding.DecodeString(x); err == nil && len(b) >= 16 &&
			strings.Contains(s, base64.StdEncoding.EncodeToString(b)) {
			return true
		}
	}
	return false
}
