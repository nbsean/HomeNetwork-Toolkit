package runtime

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// Probe pieces: providers are sub_<id>; self nodes are inline proxies of
// HomeNet-v4.yaml named <REGION>-Self-Direct-<id> / <REGION>-Self-Relay-<id>.

// Empty subscriptions may only pass a standalone probe when the active
// YAML explicitly has none and the controller confirms no sub_* entry.
func subSummary(body string, selfHosted bool) (bool, int, int) {
	root, ok := decodeJSONObject(body)
	if !ok {
		return false, 0, 0
	}
	provs, valid := root["providers"].(map[string]any)
	n, total := 0, 0
	for k, v := range provs {
		if !strings.HasPrefix(k, "sub_") {
			continue
		}
		c, fine := proxiesLen(v)
		if !fine {
			return false, 0, 0
		}
		n++
		total += c
	}
	return total > 0 || selfHosted && valid && n == 0 && json.Valid([]byte(body)), n, total
}

func (r *probeRun) subProviders(selfHosted bool) string {
	code, body := r.ctrlGet("http://" + r.ctrlBind + "/providers/proxies")
	if code != "200" || r.curlRC != 0 {
		r.p.Warn("FAIL subscription-providers: HTTP=" + orZeros(code))
		r.allOK = false
		return body
	}
	if r.p.NoSubs {
		r.p.Log("NOT_RUN subscription-providers: 意图未定义订阅（纯自建）")
		return body
	}
	ok, n, total := subSummary(body, selfHosted)
	if ok && n == 0 {
		r.p.Log("NOT_RUN subscription-providers: 运行配置无订阅（纯自建）")
		return body
	}
	line := "subscription-providers (providers=" + strconv.Itoa(n) + ", total=" + strconv.Itoa(total) + ")"
	if ok {
		r.p.Log("PASS " + line)
	} else {
		r.p.Warn("FAIL " + line + "：订阅节点数为 0")
		r.allOK = false
	}
	return body
}

// attribute (B2) runs after a failed v4 probe pass: the live Proxies
// selection chain ("now", at most 3 hops) from the loopback controller and
// the node count of every sub_* provider from the /providers/proxies body
// already read (0 = the fetch failed or was refused, e.g. HTTP 403). Names
// and counts only, each line redacted.
func (r *probeRun) attribute(provBody string) {
	hops, name := []string{"Proxies"}, "Proxies"
	for len(hops) <= 3 { // Proxies + at most 3 hops (B2 log contract)
		_, body := r.ctrlGet("http://" + r.ctrlBind + "/proxies/" + policy.URLQuote(name))
		root, _ := decodeJSONObject(body)
		now, _ := root["now"].(string)
		if now == "" || now == name {
			break
		}
		hops, name = append(hops, redacted(now)), now
	}
	r.p.Warn(redacted("失败归因 默认出口: " + strings.Join(hops, " → ")))
	root, _ := decodeJSONObject(provBody)
	provs, _ := root["providers"].(map[string]any)
	var names []string
	for k := range provs {
		if strings.HasPrefix(k, "sub_") {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	ps := []any{}
	for _, k := range names {
		n, _ := proxiesLen(provs[k])
		r.p.Warn(redacted("失败归因 订阅 " + k + ": 节点数=" + strconv.Itoa(n)))
		st := "ok"
		if n == 0 {
			st = "empty"
		}
		ps = append(ps, map[string]any{"name": redacted(k), "nodes": n, "status": st})
	}
	if r.p.Attrib != nil {
		r.p.Attrib(hops[:min(len(hops), 3)], ps) // B4 spec: <= 3 entries
	}
}
