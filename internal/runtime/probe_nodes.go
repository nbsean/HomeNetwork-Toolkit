package runtime

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// dnsTimeout bounds the nslookup child (design decision, PR-G3 C3b).
const dnsTimeout = 5 * time.Second

// dns ports the probe_once DNS step. Deliberate difference (design decision):
// bash resolves through libc (python socket.getaddrinfo); Go has no `net`
// import, so a non-literal host is resolved by exec'ing busybox `nslookup
// <host>` without a shell (5 s timeout, rc==0 → PASS). A missing nslookup is
// fail-closed (FAIL DNS), with no other resolver fallback. IP literals pass
// without any lookup, matching getaddrinfo on a numeric host. The FAIL text is
// identical to bash.
func (r *probeRun) dns() {
	host, _ := policy.URLHost(r.p.ProbeURL)
	if r.resolveHost(host) {
		r.p.Log("PASS DNS")
		return
	}
	r.p.Warn("FAIL DNS: 无法解析 " + host)
	r.allOK = false
}

func (r *probeRun) resolveHost(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if !validLookupHost(host) {
		return false
	}
	bin := r.p.look("nslookup")
	if bin == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(r.ctx, dnsTimeout)
	defer cancel()
	_, _, code, err := r.p.Run.Run(ctx, bin, []string{host}, nil)
	return err == nil && code == 0
}

// validLookupHost only admits hostname characters and never a leading '-'
// (no option injection into nslookup).
func validLookupHost(h string) bool {
	if h == "" || len(h) > 253 || h[0] == '-' {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// pyLen mirrors Python len(x or []) for decoded JSON values; ok=false where
// Python would raise TypeError.
func pyLen(v any) (int, bool) {
	switch x := v.(type) {
	case nil:
		return 0, true
	case []any:
		return len(x), true
	case map[string]any:
		return len(x), true
	case string:
		return utf8.RuneCountInString(x), true
	case bool:
		return 0, !x
	case json.Number:
		return 0, x.String() == "0" || x.String() == "0.0"
	}
	return 0, false
}

func decodeJSONObject(body string) (map[string]any, bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, false
	}
	m, ok := root.(map[string]any)
	return m, ok
}

// providerSummary is the subscription-providers python one-liner: (ok, primary,
// total, hasLanding).
func providerSummary(body string) (bool, int, int, bool) {
	root, ok := decodeJSONObject(body)
	if !ok {
		return false, 0, 0, false
	}
	provs, ok := root["providers"].(map[string]any)
	if !ok {
		if n, fine := pyLen(root["providers"]); !fine || n != 0 {
			return false, 0, 0, false
		}
		provs = map[string]any{}
	}
	_, hasLand := provs["landing_nodes"]
	primary, total, any := 0, 0, false
	for k, v := range provs {
		if !strings.HasPrefix(k, "airport_") {
			continue
		}
		any = true
		n, fine := proxiesLen(v)
		if !fine {
			return false, 0, 0, false
		}
		total += n
		if k == "airport_primary" {
			primary = n
		}
	}
	if !any {
		return false, 0, 0, hasLand
	}
	return total > 0, primary, total, hasLand
}

func proxiesLen(v any) (int, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		if n, fine := pyLen(v); !fine || n != 0 {
			return 0, false
		}
		return 0, true
	}
	return pyLen(m["proxies"])
}

func (r *probeRun) airportProviders() (string, string, bool) {
	if r.p.V4 {
		return r.subProviders()
	}
	code, body := r.ctrlGet("http://" + r.ctrlBind + "/providers/proxies")
	if code != "200" {
		r.p.Warn("FAIL airport-providers: HTTP=" + orZeros(code))
		r.allOK = false
		return code, body, false
	}
	ok, primary, total, hasLand := providerSummary(body)
	ps, ts := strconv.Itoa(primary), strconv.Itoa(total)
	if ok {
		r.p.Log("PASS airport-providers (airport_primary=" + ps + ", total=" + ts + ")")
		if primary == 0 {
			r.p.Warn("airport_primary 节点数为 0，当前已降级使用备用订阅源（total=" + ts + "）")
		}
	} else {
		r.p.Warn("FAIL airport-providers: 上游订阅加载节点数为 0（airport_primary=" + ps + ", total=" + ts + "，杜绝 COMPATIBLE 假阳性）")
		r.allOK = false
	}
	return code, body, hasLand
}

func (r *probeRun) datapath() {
	code, body := r.ctrlGet("http://" + r.ctrlBind + "/connections")
	if code != "200" {
		r.p.Warn("FAIL datapath-connections: HTTP=" + orZeros(code))
		r.allOK = false
		return
	}
	root, ok := decodeJSONObject(body)
	conns, isList := root["connections"].([]any)
	if ok && isList {
		r.p.Log("PASS datapath-connections (active=" + strconv.Itoa(len(conns)) + ")")
		return
	}
	r.p.Warn("FAIL datapath-connections: /connections 返回结构非法")
	r.allOK = false
}

func nonEmptyFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Size() > 0
}

// pickNodes selects the first direct and relay landing node: the landing file
// (or active config) first, then the controller's landing_nodes provider.
func (r *probeRun) pickNodes(apCode, apBody string) (string, string) {
	src := r.p.LandingFile
	if !nonEmptyFile(src) {
		src = r.cfg
	}
	direct, relay := "", ""
	take := func(role, name string) {
		if role == "direct" && direct == "" {
			direct = name
		}
		if role == "relay" && relay == "" {
			relay = name
		}
	}
	for _, n := range policy.ListNodes(src) {
		take(n.Role, n.Name)
	}
	if (direct == "" || relay == "") && apCode == "200" && apBody != "" {
		for _, n := range providerLandingNodes(apBody) {
			take(n.Role, n.Name)
		}
	}
	return direct, relay
}

func providerLandingNodes(body string) []policy.LandingNode {
	root, ok := decodeJSONObject(body)
	if !ok {
		return nil
	}
	provs, _ := root["providers"].(map[string]any)
	ln, _ := provs["landing_nodes"].(map[string]any)
	plist, _ := ln["proxies"].([]any)
	var out []policy.LandingNode
	for _, raw := range plist {
		p, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name := strings.TrimSpace(pyTruthyStr(p["name"]))
		if name == "" {
			continue
		}
		role := "direct"
		if pyTruthy(p["dialer-proxy"]) || pyTruthy(p["dialerProxy"]) || strings.Contains(strings.ToLower(name), "relay") {
			role = "relay"
		}
		out = append(out, policy.LandingNode{Role: role, Name: name})
	}
	return out
}

// pyTruthy mirrors bool(x) for decoded JSON: containers/strings by length,
// true and non-zero numbers are truthy (pyLen reports those as !ok).
func pyTruthy(v any) bool {
	n, ok := pyLen(v)
	return !ok || n > 0
}

// pyTruthyStr mirrors str(x or "").
func pyTruthyStr(v any) string {
	if !pyTruthy(v) {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return "True"
	}
	return ""
}
