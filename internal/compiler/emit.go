package compiler

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Text emitter. Every string scalar is written as a JSON double-quoted
// string (a valid YAML double-quoted scalar); no YAML marshaller is used.
// Credentials are read from the vault only here and only into the text.

// Skeleton markers (each must appear exactly once).
const (
	markGeneral = "# @homenet:general@"
	markDNSIPv6 = "# @homenet:dns-ipv6@"
	markFakeIP  = "# @homenet:fake-ip-filter@"
	markDNS     = "# @homenet:dns-policy@"
)

var errSkeleton = errors.New("skeleton invalid")

// forbiddenTop are the sections the compiler owns; the skeleton must not
// carry any of them.
var forbiddenTop = []string{"proxies:", "proxy-providers:", "proxy-groups:", "rule-providers:", "rules:"}

//go:noinline
func q(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// emitter writes into one bytes.Buffer whose bytes become the config text
// without a further copy (B1 sync memory).
type emitter struct {
	b bytes.Buffer
}

// spaces pads every emitted line; maxIndent is the deepest indent any
// caller uses (8: vless-ws-tls ws-opts.headers.Host). B1 review P2 4: an
// indent outside 0..maxIndent is a programming error and panics in line()
// instead of slicing past the table or writing a wrong indent;
// TestEmitIndentBound pins it.
const (
	spaces    = "        "
	maxIndent = len(spaces)
)

func (e *emitter) line(indent int, s string) {
	if indent < 0 || indent > maxIndent {
		panic("compiler: emit indent out of range")
	}
	e.b.WriteString(spaces[:indent])
	e.b.WriteString(s)
	e.b.WriteByte('\n')
}

//go:noinline
func (e *emitter) kv(indent int, k, v string) { e.line(indent, k+": "+v) }

// injectSkeleton fills the four markers with general.*, the fake-ip
// filter list and the compiler-owned dns keys and refuses a skeleton that
// owns compiler sections or include-all keys.
func injectSkeleton(skel string, general map[string]any, fakeIP []string, dns dnsModel) (string, error) {
	skel = strings.ReplaceAll(skel, "\r\n", "\n")
	for _, m := range []string{markGeneral, markDNSIPv6, markFakeIP, markDNS} {
		if strings.Count(skel, m) != 1 {
			return "", errSkeleton
		}
	}
	for _, ln := range strings.Split(skel, "\n") {
		for _, f := range forbiddenTop {
			if strings.HasPrefix(ln, f) {
				return "", errSkeleton
			}
		}
		if strings.Contains(ln, "include-all") || strings.Contains(ln, "<INPUT_") {
			return "", errSkeleton
		}
	}
	ipv6 := strconv.FormatBool(general["ipv6"] != false)
	gen := "ipv6: " + ipv6 + "\ngeodata-loader: " + q(orDefault(asStr(general["geodata_loader"]), "memconservative")) +
		"\nfind-process-mode: " + q(orDefault(asStr(general["find_process_mode"]), "off"))
	skel = strings.Replace(skel, markGeneral, gen, 1)
	skel = replaceIndented(skel, markDNSIPv6, func(ind string) string { return ind + "ipv6: " + ipv6 })
	skel = replaceIndented(skel, markFakeIP, func(ind string) string {
		var out []string
		for _, d := range fakeIP {
			out = append(out, ind+"- "+q(d))
		}
		if len(out) == 0 {
			return ind + "# (none)"
		}
		return strings.Join(out, "\n")
	})
	skel = replaceIndented(skel, markDNS, func(ind string) string { return dnsBlock(dns, ind) })
	return skel, nil
}

// replaceIndented replaces the marker line, keeping its indentation.
func replaceIndented(text, mark string, repl func(indent string) string) string {
	i := strings.Index(text, mark)
	start := strings.LastIndexByte(text[:i], '\n') + 1
	return text[:start] + repl(text[start:i]) + text[i+len(mark):]
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

var errCred = errors.New("credential missing")

// pwNodeKeys are the optional (vault field, Mihomo key) pairs of the
// password node protocols: [0] anytls, [1] hysteria2 (fingerprint is the
// required certificate pin there, always present after vault validation).
var pwNodeKeys = [...][]string{
	{"sni", "sni", "fingerprint", "client-fingerprint", "ca_sha256", "fingerprint"},
	{"sni", "sni", "fingerprint", "fingerprint", "up", "up", "down", "down"},
}

// proxies writes the self nodes (credential fields from the vault).
func (e *emitter) proxies(p *plan, st *vault.Store) error {
	if len(p.nodes) == 0 {
		e.line(0, "proxies: []")
		return nil
	}
	e.line(0, "proxies:")
	for _, n := range p.nodes {
		c, ok := st.Cred(n.ref)
		if !ok || c.Type != vault.TypeNode {
			return errCred
		}
		if err := e.node(n, c.Fields); err != nil {
			return err
		}
	}
	return nil
}

func (e *emitter) node(n selfNode, f map[string]string) error {
	port, err := strconv.Atoi(f["port"])
	if err != nil {
		return errCred
	}
	e.line(2, "- name: "+q(n.name))
	switch f["protocol"] {
	case "vless-reality":
		e.kv(4, "type", "vless")
		e.kv(4, "server", q(f["server"]))
		e.kv(4, "port", strconv.Itoa(port))
		e.kv(4, "uuid", q(f["uuid"]))
		e.kv(4, "network", "tcp")
		e.kv(4, "tls", "true")
		e.kv(4, "udp", "true")
		e.kv(4, "flow", q(orDefault(f["flow"], "xtls-rprx-vision")))
		e.optional("servername", f["sni"])
		e.kv(4, "client-fingerprint", q(orDefault(f["fingerprint"], "chrome")))
		e.line(4, "reality-opts:")
		e.kv(6, "public-key", q(f["public_key"]))
		e.kv(6, "short-id", q(f["short_id"]))
		if f["mlkem"] != "off" { // v2.2.0: Xray >= 26.9.8 needs the key share (MLKEMMinCore)
			e.kv(6, "support-x25519mlkem768", "true")
		}
	case "vless-ws-tls":
		// v1.3 B2 (behind a CDN): VLESS over ws (v1.19.2+) or xhttp
		// (v1.19.22+, coreGate); TLS verified against servername (sni, else
		// host), never skip-cert-verify; no flow (vision is tcp only).
		tr := f["transport"]
		e.kv(4, "type", "vless")
		e.kv(4, "server", q(f["server"]))
		e.kv(4, "port", strconv.Itoa(port))
		e.kv(4, "uuid", q(f["uuid"]))
		e.kv(4, "network", tr)
		e.kv(4, "tls", "true")
		e.kv(4, "udp", "true")
		e.kv(4, "servername", q(orDefault(f["sni"], f["host"])))
		e.kv(4, "client-fingerprint", q(orDefault(f["fingerprint"], "chrome")))
		e.optional("fingerprint", f["ca_sha256"]) // B3: CA pin (CoreRequirement)
		e.line(4, tr+"-opts:")
		e.kv(6, "path", q(f["path"]))
		if tr == "xhttp" {
			e.kv(6, "host", q(f["host"]))
		} else {
			e.line(6, "headers:")
			e.kv(8, "Host", q(f["host"]))
		}
	case "vmess":
		// v1.6.0 PR V: AEAD vmess (alterId 0); http = HTTP/1.1 obfuscation
		// (GET + one path), ws with an optional Host; TLS verified, never
		// skip-cert-verify.
		e.kv(4, "type", "vmess")
		e.kv(4, "server", q(f["server"]))
		e.kv(4, "port", strconv.Itoa(port))
		e.kv(4, "uuid", q(f["uuid"]))
		e.kv(4, "alterId", "0")
		e.kv(4, "cipher", orDefault(f["cipher"], "auto"))
		e.kv(4, "udp", "true")
		if f["tls"] == "true" {
			e.kv(4, "tls", "true")
			e.optional("servername", f["sni"])
		}
		nw := f["network"]
		e.kv(4, "network", nw)
		switch nw {
		case "http":
			e.line(4, "http-opts:")
			e.kv(6, "method", q("GET"))
			e.kv(6, "path", "["+q(f["path"])+"]")
			if f["host"] != "" {
				e.line(6, "headers:")
				e.kv(8, "Host", "["+q(f["host"])+"]")
			}
		case "ws":
			e.line(4, "ws-opts:")
			e.kv(6, "path", q(f["path"]))
			if f["host"] != "" {
				e.line(6, "headers:")
				e.kv(8, "Host", q(f["host"]))
			}
		}
	case "anytls", "hysteria2":
		// Password nodes share one table-driven body; hysteria2 never gets
		// skip-cert-verify or obfs (its certificate is pinned by fingerprint).
		p := f["protocol"]
		e.kv(4, "type", p)
		e.kv(4, "server", q(f["server"]))
		e.kv(4, "port", strconv.Itoa(port))
		e.kv(4, "password", q(f["password"]))
		opt := pwNodeKeys[0]
		if p == "hysteria2" {
			opt = pwNodeKeys[1]
			e.kv(4, "alpn", `["h3"]`)
		}
		for i := 0; i+1 < len(opt); i += 2 {
			e.optional(opt[i+1], f[opt[i]])
		}
	default:
		return errCred
	}
	if n.dialer != "" {
		e.kv(4, "dialer-proxy", q(n.dialer))
	}
	return nil
}

func (e *emitter) optional(k, v string) {
	if v != "" {
		e.kv(4, k, q(v))
	}
}

func (e *emitter) providers(p *plan, st *vault.Store, subRefs map[string]string) error {
	if len(p.subs) == 0 {
		e.line(0, "proxy-providers: {}") // B2 pure self-hosted
		return nil
	}
	e.line(0, "proxy-providers:")
	for _, s := range p.subs {
		c, ok := st.Cred(subRefs[s.id])
		if !ok || c.Type != vault.TypeURL {
			return errCred
		}
		name := providerPrefix + s.id
		e.line(2, name+":")
		e.kv(4, "type", "http")
		e.kv(4, "url", q(c.Value))
		// P2-5: the path OpenClash init.d would rewrite it to (no-op there);
		// the F1 seed and the LKG already use proxy_provider/.
		e.kv(4, "path", q("./proxy_provider/"+name+".yaml"))
		e.kv(4, "interval", "86400")
		// v1.6.0: the download never follows the rules (a cold start with a
		// self-hosted pool first in Proxies would dial it through a relay
		// whose airport front has no nodes yet).
		e.kv(4, "proxy", "DIRECT")
		e.line(4, "header:")
		e.line(6, "User-Agent:")
		e.line(8, "- "+q(providerUA))
		if s.filter != "" {
			e.kv(4, "filter", q(s.filter))
		}
		e.kv(4, "exclude-filter", q(selfExclude))
		e.line(4, "health-check:")
		e.kv(6, "enable", "true")
		e.kv(6, "url", q(probeURL))
		e.kv(6, "interval", strconv.Itoa(s.health))
		e.kv(6, "lazy", "true")
	}
	return nil
}

// Only the selected business group probes its bound pools faster. Keep
// pool members, provider checks, manual fallback and the weak preset intact.
func (p *plan) quickCheck(name string) bool {
	if p.general["network_preset"] == "weak" {
		return false
	}
	for _, s := range sensitiveTable {
		if name == s.group {
			cfg := asMap(p.sensitive[s.key])
			return cfg["fast_recovery"] == true && len(asList(cfg["pools"])) > 0
		}
	}
	return false
}

type probeSchedule struct {
	interval        int
	timeout, failed string
	lazy            bool
}

func (p *plan) fastPool(m *model, g group) bool {
	if !strings.HasPrefix(g.name, poolGroupPrefix) || (g.typ != "fallback" && g.typ != "url-test") || len(g.proxies) == 0 || len(g.proxies) > 3 {
		return false
	}
	for _, member := range g.proxies {
		i, ok := m.pidx[member]
		if !ok || !p.fastPaths[m.proxies[i].dialer] {
			return false
		}
	}
	return true
}

// Only the fastest of identical fail-closed guards needs to wake a
// shared pool when idle. Mihomo stores health per member and probe URL.
// Different member order, service checks and non-opted paths stay separate.
func (p *plan) sharedCheck(m *model, g group) bool {
	if len(g.proxies) != 2 || g.proxies[0] != "REJECT" || !p.fastPaths[g.proxies[1]] || p.general["network_preset"] == "weak" {
		return false
	}
	i, ok := m.gidx[g.proxies[1]]
	if !ok || !p.fastPool(m, m.groups[i]) {
		return false
	}
	url, _ := p.groupProbe(g)
	if url != probeURL {
		return false
	}
	for _, name := range []string{gYouTube, gNetflix, gStream, gAI, gHQ} {
		if name == g.name {
			break
		}
		i, ok := m.gidx[name]
		if !ok || !streamGroups[name] && !p.quickCheck(name) {
			continue
		}
		other := m.groups[i]
		u, _ := p.groupProbe(other)
		if other.typ == "fallback" && u == url && slices.Equal(g.proxies, other.proxies) {
			return true
		}
	}
	return false
}

// Keep a slow independent check even on idle reject guards. The observer
// accelerates only a confirmed outage; provider schedules stay independent.
func (p *plan) probeFor(m *model, g group) probeSchedule {
	guard := (g.name == gAI || g.name == gHQ || g.name == gLowOnly || customPath(g.name)) && len(g.proxies) > 1 && g.proxies[0] == "REJECT"
	policy := probeSchedule{staggered(p.health, g.name), groupTimeoutMS, groupMaxFailed, !guard}
	// Preserve the core's lazy/guard behavior.
	if p.fastPaths[g.name] {
		policy.failed = "2"
		// Exercise only a recently used landing. Keep the independent
		// fail-closed guard and all subscription schedules intact.
		if policy.lazy && p.fastPool(m, g) {
			pace := 30 * len(g.proxies)
			if p.general["network_preset"] == "weak" {
				pace *= 2
			}
			policy.interval = min(policy.interval, pace)
		}
		return policy
	}
	if streamGroups[g.name] && g.typ == "fallback" {
		policy.interval, policy.lazy, policy.failed = 60, p.sharedCheck(m, g), "2"
		if p.general["network_preset"] == "weak" {
			policy.interval = 90
		}
		if g.name == gNetflix {
			policy.interval += 3
		} else if g.name == gStream {
			policy.interval += 6
		}
		return policy
	}
	// A blocked first hop stops receiving traffic. Recheck its subscription
	// groups, never all their members. A second health mark on the landing
	// pool can otherwise keep a business group blocked for another full cycle.
	if g.name == gLowOnly {
		policy.interval = 60
		if p.general["network_preset"] == "weak" {
			policy.interval = 75
		}
	} else if p.general["network_preset"] == "weak" && (g.name == gAI || g.name == gHQ) {
		for _, pool := range p.pools {
			if pool["front"] == "low_cost_only" && slices.Contains(g.proxies, poolGroupPrefix+asStr(pool["id"])) {
				policy.interval = 90
				if g.name == gHQ {
					policy.interval = 97
				}
				break
			}
		}
	}
	// An allowed fallback should recheck its primary during the core's
	// own dial attempts. Never retry a user request in HomeNet or change
	// the member order. Keep lazy checks intact.
	if (g.name == gAI || g.name == gHQ) && len(g.proxies) > 1 && g.proxies[len(g.proxies)-1] == gProxies {
		policy.failed = "2"
	}
	if p.quickCheck(g.name) {
		policy.interval, policy.failed, policy.lazy = 69, "2", g.typ == "fallback" && p.sharedCheck(m, g)
		if g.name == gHQ {
			policy.interval = 72
		}
	}
	return policy
}

// Only explicit media groups may send periodic requests to service origins.
// These are fixed HTTPS endpoints, never addresses from a subscription.
func (p *plan) groupProbe(g group) (string, string) {
	key := mediaKey(g.name)
	if key != "" && g.typ == "fallback" && asMap(asMap(p.general["media_exits"])[key])["service_probe"] == true {
		return mediaEndpoint(key)
	}
	return probeURL, ""
}

func mediaEndpoint(key string) (string, string) {
	switch key {
	case "stream":
		return "https://open.spotify.com/", "200-399"
	case "netflix":
		return "https://www.netflix.com/", "200-399/405" // This origin may reject HEAD.
	case "youtube":
		return "https://www.youtube.com/generate_204", "204"
	}
	return probeURL, ""
}

func (e *emitter) groups(m *model, p *plan) {
	e.line(0, "proxy-groups:")
	for _, g := range m.groups {
		e.line(2, "- name: "+q(g.name))
		e.kv(4, "type", g.typ)
		if g.emptyFallback != "" {
			e.kv(4, "empty-fallback", g.emptyFallback)
		}
		if len(g.use) > 0 {
			e.line(4, "use:")
			for _, u := range g.use {
				e.line(6, "- "+q(u))
			}
		}
		if f := groupFilter(g.name); f != "" {
			e.kv(4, "filter", q(f))
		}
		if len(g.proxies) > 0 {
			e.line(4, "proxies:")
			for _, x := range g.proxies {
				e.line(6, "- "+q(x))
			}
		}
		if g.name == gDownload { // v2.1.0: probed from start (no traffic is needed to find a dead proxy)
			e.kv(4, "url", q(probeURL))
			e.kv(4, "interval", downloadInterval)
			e.kv(4, "lazy", "false")
			e.kv(4, "timeout", groupTimeoutMS)
			e.kv(4, "max-failed-times", groupMaxFailed)
			continue
		}
		if g.typ != "select" {
			url, expected := p.groupProbe(g)
			e.kv(4, "url", q(url))
			if expected != "" {
				e.kv(4, "expected-status", q(expected))
			}
			policy := p.probeFor(m, g)
			e.kv(4, "interval", strconv.Itoa(policy.interval))
			e.kv(4, "lazy", strconv.FormatBool(policy.lazy))
			e.kv(4, "timeout", policy.timeout)
			e.kv(4, "max-failed-times", policy.failed)
		}
		if g.typ == "url-test" {
			e.kv(4, "tolerance", orDefault(p.tolerance, urlTestTolerance))
			// v2.0.0: OpenClash's Smart switch turns url-test groups into smart
			// groups (so does the hot-reload overlay); uselightgbm is a smart
			// group option, ignored by other group types.
			if p.lgbm {
				e.kv(4, "uselightgbm", "true")
			}
		}
	}
}

// staggered is the probe interval of one non-select group (B1). All groups
// used to share health_interval_s and probed in lockstep; each now gets a
// deterministic offset derived from its name, so it does not depend on the
// group order or on which other groups exist:
//
//	span   = max(health, 0) / 10                 (integer division, ±10 %)
//	h      = FNV-1a-32(UTF-8 bytes of the name)
//	offset = int(h mod (2*span+1)) - span        (in [-span, +span])
//	result = clamp(health + offset, 60, 3600)
//
// e.g. health 300 gives an interval in [270, 330].
func staggered(health int, name string) int {
	span := max(health, 0) / 10
	h := uint32(2166136261)
	for i := 0; i < len(name); i++ {
		h = (h ^ uint32(name[i])) * 16777619
	}
	v := health + int(h%uint32(2*span+1)) - span
	return min(max(v, 60), 3600)
}

// groupFilter is the region node filter of a per-subscription region group.
func groupFilter(name string) string {
	if regionGroupID(name) == "" {
		return ""
	}
	for _, r := range regionTable {
		if strings.HasPrefix(name, r.flag+" "+r.code+"-") {
			return r.filter
		}
	}
	return ""
}

// customSet is one intent rule_sets[] entry as the emitter needs it.
type customSet struct{ behavior, format, ref, url, interval string }

func customSetBehaviors(doc map[string]any) map[string]string {
	out := map[string]string{}
	for _, r := range asList(doc["rule_sets"]) {
		m := asMap(r)
		out[customSetPrefix+asStr(m["id"])] = asStr(m["behavior"])
	}
	return out
}

func customSetSpecs(doc map[string]any) map[string]customSet {
	out := map[string]customSet{}
	for _, r := range asList(doc["rule_sets"]) {
		m := asMap(r)
		iv := "86400"
		if n := asInt(m["interval_s"]); n > 0 {
			iv = strconv.Itoa(n)
		}
		out[customSetPrefix+asStr(m["id"])] = customSet{asStr(m["behavior"]), asStr(m["format"]), asStr(m["url_ref"]), asStr(m["url"]), iv}
	}
	return out
}

func (e *emitter) rules(rules []string, custom map[string]customSet, st *vault.Store, pinned map[string]bool, inline map[string][]string) error {
	used := map[string]bool{}
	for _, r := range rules {
		if f := strings.Split(r, ","); f[0] == "RULE-SET" {
			used[f[1]] = true
		}
	}
	for key := range inline {
		used[key] = true
	}
	names := make([]string, 0, len(used))
	for n := range used {
		names = append(names, n)
	}
	sort.Strings(names)
	e.line(0, "rule-providers:")
	for _, n := range names {
		if payload, ok := inline[n]; ok {
			e.line(2, n+":")
			e.kv(4, "type", "inline")
			e.kv(4, "behavior", "domain")
			e.line(4, "payload:")
			for _, value := range payload {
				e.line(6, "- "+q(value))
			}
			continue
		}
		if cs, ok := custom[n]; ok { // v1.6.0 PR C: URL from the vault; v2.1.0: or inline
			url := cs.url
			if cs.ref != "" {
				c, ok := st.Cred(cs.ref)
				if !ok || c.Type != vault.TypeURL {
					return errCred
				}
				url = c.Value
			}
			e.line(2, n+":")
			e.kv(4, "type", "http")
			e.kv(4, "behavior", cs.behavior)
			e.kv(4, "format", cs.format)
			e.kv(4, "url", q(url))
			e.kv(4, "path", q("./rule_provider/"+n+"."+customSetExt[cs.format]))
			e.kv(4, "interval", cs.interval)
			continue
		}
		src, ok := providerSource(n)
		if !ok {
			return errCred
		}
		e.line(2, n+":")
		e.kv(4, "type", "http")
		e.kv(4, "behavior", src[0])
		if sk, ok := sukka[n]; ok {
			e.kv(4, "format", "text")
			e.kv(4, "url", q(sukkaBase+sk[1]+".txt"))
			e.kv(4, "path", q("./rule_provider/"+n+".txt"))
			e.kv(4, "interval", "43200")
			continue
		}
		e.kv(4, "format", "mrs")
		base, cache := ruleProviderBase, n
		if pinned[n] {
			rev := strings.TrimSpace(serviceRevision)
			base = strings.Replace(base, "@meta/", "@"+rev+"/", 1)
			cache = "hn-" + rev + "-" + n
		}
		e.kv(4, "url", q(base+src[1]+".mrs"))
		e.kv(4, "path", q("./rule_provider/"+cache+".mrs"))
		e.kv(4, "interval", "86400")
	}
	e.line(0, "rules:")
	for _, r := range rules {
		e.line(2, "- "+q(r))
	}
	return nil
}
