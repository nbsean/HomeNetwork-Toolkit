// SPDX-License-Identifier: GPL-3.0-or-later
package txn

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// Refresh the actual pool, not REJECT. A check against REJECT can never
// clear stale health. No selection writes, application retries or timer changes.
func (e *Engine) recoverNetwork(ctx context.Context, h *hotState, raw []byte) bool {
	e.NetworkState = "unverified"
	check, cancel := context.WithTimeout(ctx, 28*time.Second)
	defer cancel()
	pools, groups := compiler.RecoveryPools(raw)
	test := e.networkProbe
	if test == nil {
		test = e.ProbeEnv(true).CheckNetwork
	}
	pending := append([]string{"Proxies"}, pools...)
	for attempt := 0; attempt < 3; attempt++ {
		if attempt != 0 {
			e.sleep(check, attempt)
		}
		if check.Err() != nil || readPressure() != nil {
			break
		}
		// Leave a separate budget for real requests even on a dead pool.
		probe, stop := context.WithTimeout(check, 7*time.Second)
		var failed []string
		for _, name := range pending {
			if probe.Err() != nil || readPressure() != nil || e.ctlCallT(probe, h.running, "GET", compiler.RecoveryDelayPath(name), 4) != "200" {
				failed = append(failed, name)
			}
		}
		stop()
		pending = failed
		if check.Err() != nil || readPressure() != nil {
			break
		}
		ok := test(check, h.running, h.pid)
		id, tok := e.settleSample(check)
		if tok != "" || id.PID != h.pid || check.Err() != nil {
			break
		}
		if !ok {
			pending = append([]string{"Proxies"}, pools...)
			e.Warn("[network] 日常出口或 DNS 未通过，限时复测")
			continue
		}
		restricted := false
		for _, group := range groups {
			var sel struct{ Now string }
			s := e.ctlBody(check, h.running, "/proxies/"+policy.URLQuote(group))
			if json.Unmarshal([]byte(s), &sel) != nil || sel.Now == "" || sel.Now == "REJECT" {
				restricted = true
			}
		}
		if check.Err() != nil {
			break
		}
		if restricted && attempt < 2 && check.Err() == nil {
			pending = pools
			continue
		}
		if restricted {
			e.NetworkState = "restricted"
			e.Warn("[network] 日常出口和 DNS 通过，专用组仍拒绝或未确认，保留原策略")
		} else {
			e.NetworkState = "verified"
			e.Log("[network] 日常出口和 DNS 通过")
		}
		return true
	}
	e.Warn("[network] 未确认出口和 DNS 可用")
	return false
}

func (e *Engine) providerWarnings(nodes map[string]int) {
	for i, item := range e.v4Airports() {
		m, _ := item.(map[string]any)
		id, _ := m["id"].(string)
		if nodes["sub_"+id] < 1 {
			e.sourceWarning("订阅 " + strconv.Itoa(i+1) + " 未确认有可用节点")
		}
	}
}

func (e *Engine) missingRuleWarning(name string) { e.ruleWarning(name, " 缺失或为空") }
func (e *Engine) ruleWarning(name, suffix string) {
	if name == "?" {
		e.sourceWarning("未读取到规则集状态")
		return
	}
	label := "规则集"
	if compiler.ManagedRuleURL(name+".txt") != "" || compiler.ManagedRuleURL(name+".mrs") != "" {
		label += " " + name
	} else if strings.HasPrefix(name, "u-") && e.v4 != nil {
		sets, _ := e.v4.mode.Intent.Doc["rule_sets"].([]any)
		for i, item := range sets {
			m, _ := item.(map[string]any)
			if m["id"] == name[2:] {
				label = "自定义规则集 " + strconv.Itoa(i+1)
				break
			}
		}
	}
	e.sourceWarning(label + suffix)
}
