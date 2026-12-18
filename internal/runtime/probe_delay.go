package runtime

import (
	"encoding/json"
	"slices"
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

// nodes runs the direct/relay delay checks of the first self node of each
// role (inline proxies: /proxies/<node>/delay).
func (r *probeRun) nodes(direct, relay string) {
	retries := nodeRetries(r.p.NodeRetries)
	encURL := policy.URLQuote(r.p.ProbeURL)
	for _, role := range []string{"direct", "relay"} {
		node := direct
		if role == "relay" {
			node = relay
		}
		if node == "" {
			r.p.Log("NOT_RUN " + role + ": 意图未定义该角色的自建节点")
			continue
		}
		r.nodeDelay(role, node, node, encURL, retries)
	}
}

// A real member (even one containing "Smart") takes precedence. A Smart
// algorithm marker is not a proxy name. In that case use just the group's
// own /proxies/<group>/delay, never /group/<group>/delay or an arbitrary
// member. A stale pin or an explicit rejection cannot authorize a probe.
func activeTarget(group, body string) (target, label string) {
	var p struct {
		Name string
		proxyStats
	}
	if json.Unmarshal([]byte(body), &p) != nil || p.Name != "" && p.Name != group ||
		p.Now == "" || p.Now == group || p.Now == "." || p.Now == ".." || len(p.All) == 0 ||
		p.Now == "REJECT" || p.Now == "REJECT-DROP" || p.Fixed != "" && p.Fixed != p.Now {
		return "", ""
	}
	if slices.Contains(p.All, p.Now) {
		return p.Now, "selected"
	}
	if p.Fixed == "" && strings.EqualFold(p.Type, "smart") && smartMarker(&p.proxyStats) &&
		!slices.Contains(p.All, "") && !slices.Contains(p.All, group) {
		return group, "Smart"
	}
	return "", ""
}

// Missing optional groups remain NOT_RUN. An existing group without a
// verified selection must not make an active probe pass.
func (r *probeRun) activeGroups() {
	checked := false
	for i, g := range r.p.Groups {
		if slices.Contains(r.p.Groups[:i], g) {
			continue
		}
		code, body := r.ctrlGet("http://" + r.ctrlBind + "/proxies/" + policy.URLQuote(g))
		if code == "404" && r.curlRC == 0 {
			if r.p.RequireGroups {
				r.p.Warn("FAIL active " + g + " (unconfirmed): 已选组不在运行配置中")
				r.allOK = false
			} else {
				r.p.Log("NOT_RUN active (" + g + "): 无当前选择")
			}
			continue
		}
		target, label := activeTarget(g, body)
		if r.curlRC != 0 || code != "200" || target == "" {
			r.p.Warn("FAIL active " + g + " (unconfirmed): 无法确认当前选择或已拒绝")
			r.allOK = false
			continue
		}
		checked = true
		r.nodeDelay("active "+g, target, label, policy.URLQuote(r.p.ProbeURL), 1)
	}
	if !checked {
		r.allOK = false
	}
}

func (r *probeRun) nodeDelay(role, node, label, encURL string, retries int) {
	enc := policy.URLQuote(node)
	q := "?url=" + encURL + "&timeout=5000&expected=204"
	delayURL := "http://" + r.ctrlBind + "/proxies/" + enc + "/delay" + q
	code, ok := "", "0"
	for attempt := 1; attempt <= retries; attempt++ {
		c, body := r.ctrlGet(delayURL)
		code = c
		if r.p.Groups == nil {
			ok = delayValid(body)
		} else if r.curlRC == 0 && positiveDelay([]byte(body)) > 0 {
			ok = "1"
		}
		if code == "200" && ok == "1" && r.curlRC == 0 {
			r.p.Log("PASS " + role + " (" + label + ")")
			return
		}
		if attempt < retries {
			r.p.sleep(2)
		}
	}
	r.p.Warn("FAIL " + role + " (" + label + "): HTTP=" + orZeros(code) + " delay_valid=" + ok)
	r.allOK = false
}
