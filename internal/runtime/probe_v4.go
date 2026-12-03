package runtime

import (
	"strconv"
	"strings"
)

// v4 probe branch (T-C V2-2): providers are sub_<id>; there is no
// landing_nodes provider, self nodes are inline proxies of HomeNet-v4.yaml.

// subSummary counts the nodes of the sub_* providers (ok when any > 0).
func subSummary(body string) (bool, int, int) {
	root, ok := decodeJSONObject(body)
	if !ok {
		return false, 0, 0
	}
	provs, _ := root["providers"].(map[string]any)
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
	return total > 0, n, total
}

func (r *probeRun) subProviders() (string, string, bool) {
	code, body := r.ctrlGet("http://" + r.ctrlBind + "/providers/proxies")
	if code != "200" {
		r.p.Warn("FAIL subscription-providers: HTTP=" + orZeros(code))
		r.allOK = false
		return code, body, false
	}
	if r.p.NoSubs {
		r.p.Log("NOT_RUN subscription-providers: 意图未定义订阅（纯自建）")
		return code, body, false
	}
	ok, n, total := subSummary(body)
	line := "subscription-providers (providers=" + strconv.Itoa(n) + ", total=" + strconv.Itoa(total) + ")"
	if ok {
		r.p.Log("PASS " + line)
	} else {
		r.p.Warn("FAIL " + line + "：订阅节点数为 0")
		r.allOK = false
	}
	return code, body, false
}
