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

// pickNodes selects the first direct and relay self node from the inline
// proxies of the running config (<REGION>-Self-Direct-<id> /
// <REGION>-Self-Relay-<id>). A standalone probe cannot rely on the
// current draft. Use the compiler's explicit empty provider map and
// an actual self node as evidence, never a missing section alone.
func (r *probeRun) pickNodes() (string, string, bool) {
	direct, relay := "", ""
	empty := false
	root, err := policy.ParseBoundedYAML(readCapped(r.cfg), policy.MaxRuntimePolicyBytes, policy.MaxYAMLAliases)
	if err != nil || root == nil || root.Kind != policy.YMap {
		return "", "", false
	}
	for i, k := range root.Keys {
		if k == "proxy-providers" {
			empty = root.Vals[i].Kind == policy.YMap && len(root.Vals[i].Keys) == 0
		}
		if k != "proxies" || root.Vals[i].Kind != policy.YSeq {
			continue
		}
		for _, it := range root.Vals[i].Items {
			if it.Kind != policy.YMap {
				continue
			}
			for j, kk := range it.Keys {
				if kk != "name" || it.Vals[j].Kind != policy.YScalar {
					continue
				}
				n := strings.TrimSpace(it.Vals[j].Value)
				switch {
				case direct == "" && strings.Contains(n, "-Self-Direct-"):
					direct = n
				case relay == "" && strings.Contains(n, "-Self-Relay-"):
					relay = n
				}
			}
		}
	}
	return direct, relay, empty && (direct != "" || relay != "")
}

func readCapped(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > policy.MaxRuntimePolicyBytes {
		return nil
	}
	return b
}
