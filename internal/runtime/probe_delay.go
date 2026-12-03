package runtime

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// nodeRetries mirrors `${NODE_PROBE_RETRIES:-2}` with the bash guard
// (non-numeric or <1 → 1).
func nodeRetries(raw string) int {
	if raw == "" {
		raw = "2"
	}
	if !isDigitStr(raw) {
		return 1
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 1
	}
	return n
}

// delayValid mirrors `isinstance(d, int) and d > 0` on the decoded "delay"
// (Python bool is an int subclass, so true counts as 1).
func delayValid(body string) string {
	root, ok := decodeJSONObject(body)
	if !ok {
		return "0"
	}
	switch d := root["delay"].(type) {
	case bool:
		if d {
			return "1"
		}
	case json.Number:
		s := d.String()
		if strings.ContainsAny(s, ".eE") || strings.HasPrefix(s, "-") || strings.TrimLeft(s, "0") == "" {
			return "0"
		}
		return "1"
	}
	return "0"
}

func (r *probeRun) useProvider(apCode string, hasLanding bool) bool {
	if apCode == "200" {
		return hasLanding
	}
	return nonEmptyFile(r.p.LandingFile)
}

// nodes runs the direct/relay delay checks with provider healthcheck and
// the 404 fallback to /proxies/<node>/delay.
func (r *probeRun) nodes(apCode, apBody string, hasLanding bool) {
	direct, relay := r.pickNodes(apCode, apBody)
	useProv := r.useProvider(apCode, hasLanding)
	retries := nodeRetries(r.p.NodeRetries)
	encURL := policy.URLQuote(r.p.ProbeURL)
	for _, role := range []string{"direct", "relay"} {
		node := direct
		if role == "relay" {
			node = relay
		}
		if node == "" && r.p.V4 {
			r.p.Log("NOT_RUN " + role + ": 意图未定义该角色的自建节点（v4）")
			continue
		}
		if node == "" {
			r.p.Warn("FAIL " + role + ": 配置中缺少 " + role + " 角色落地节点")
			r.allOK = false
			continue
		}
		r.nodeDelay(role, node, encURL, useProv, retries)
	}
}

// activeGroups (B4 scope=active) probes the current selection of each
// group once: never a "test all" burst. A group that is absent or has no
// selection is NOT_RUN, not a failure.
func (r *probeRun) activeGroups() {
	for _, g := range r.p.Groups {
		code, body := r.ctrlGet("http://" + r.ctrlBind + "/proxies/" + policy.URLQuote(g))
		root, _ := decodeJSONObject(body)
		now, _ := root["now"].(string)
		if code != "200" || now == "" {
			r.p.Log("NOT_RUN active (" + g + "): 无当前选择")
			continue
		}
		r.nodeDelay("active "+g, now, policy.URLQuote(r.p.ProbeURL), false, 1)
	}
}

func (r *probeRun) nodeDelay(role, node, encURL string, useProv bool, retries int) {
	enc := policy.URLQuote(node)
	q := "?url=" + encURL + "&timeout=5000&expected=204"
	delayURL := "http://" + r.ctrlBind + "/proxies/" + enc + "/delay" + q
	code, ok := "", "0"
	for attempt := 1; attempt <= retries; attempt++ {
		url := delayURL
		if useProv {
			url = "http://" + r.ctrlBind + "/providers/proxies/landing_nodes/" + enc + "/healthcheck" + q
		}
		c, body := r.ctrlGet(url)
		if useProv && c == "404" {
			r.p.Warn(role + " (" + node + "): provider healthcheck 返回 404，自动回退至 /proxies/" + enc + "/delay")
			c, body = r.ctrlGet(delayURL)
		}
		code, ok = c, delayValid(body)
		if code == "200" && ok == "1" {
			r.p.Log("PASS " + role + " (" + node + ")")
			return
		}
		if attempt < retries {
			r.p.sleep(2)
		}
	}
	r.p.Warn("FAIL " + role + " (" + node + "): HTTP=" + orZeros(code) + " delay_valid=" + ok)
	r.allOK = false
}
