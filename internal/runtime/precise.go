// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// Read only a named proxy, enforcing the same controller path and
// JSON checks for front, landing and service observations.
func readProxy(get func(string) []byte, name string, out any) error {
	return json.Unmarshal(get("/proxies/"+policy.URLQuote(name)), out)
}

// The configured order includes any fail-closed guard or fallback tail.
// Callers decide whether they can use a pinned or rejected selection.
func readFront(get func(string) []byte, group string, order []string) *proxyStats {
	var p proxyStats
	if readProxy(get, group, &p) != nil || !p.selectedFallback() || !slices.Equal(order, p.All) {
		return nil
	}
	return &p
}

// Revalidate a previously verified member and its complete group just
// before probing. A manual choice invalidates the original observation.
func (p *proxyStats) unchangedFallback(selected string, order []string) bool {
	return p.Fixed == "" && p.Now == selected && strings.EqualFold(p.Type, "fallback") && slices.Equal(p.All, order)
}

type recoveryGroup struct {
	proxyStats
	TestURL, ExpectedStatus string
}

func (p *recoveryGroup) ordinary() bool {
	return (p.TestURL == "" || p.TestURL == compiler.RecoveryProbeURL) &&
		(p.ExpectedStatus == "" || p.ExpectedStatus == "*" || p.ExpectedStatus == "204")
}

func (p *recoveryGroup) matches(group string, site bool) bool {
	if !site {
		return p.ordinary()
	}
	url, status := compiler.MediaProbeTarget(group, true)
	return (p.TestURL == "" || p.TestURL == url) && (p.ExpectedStatus == "" || p.ExpectedStatus == status)
}

func currentCandidate(c mediaCandidate, get func(string) []byte) bool {
	var p recoveryGroup
	return readProxy(get, c.group, &p) == nil && p.unchangedFallback(c.selected, c.all) && p.matches(c.group, c.site)
}

// Only decode URL history on targeted local reads during an outage.
// Never expand the all-proxies response or store URL keys in media.json.
type recoverySample struct {
	recoveryGroup
	Extra json.RawMessage
	// Override proxyStats.History only here. An explicit zero is failure
	// evidence, while a missing or null delay is unknown.
	History []struct {
		Delay *int
		Time  string
	}
}

func (s *recoverySample) result(url string, legacy bool) (time.Time, int) {
	state := s
	if len(s.Extra) != 0 || !legacy {
		var extra map[string]json.RawMessage
		state = new(recoverySample)
		if json.Unmarshal(s.Extra, &extra) != nil || json.Unmarshal(extra[url], state) != nil {
			return time.Time{}, -1
		}
	}
	if state.Alive == nil || len(state.History) == 0 {
		return time.Time{}, -1
	}
	last := state.History[len(state.History)-1]
	at, err := time.Parse(time.RFC3339Nano, last.Time)
	if err != nil || at.Unix() <= 0 || last.Delay == nil || *last.Delay < 0 || *last.Delay > 65535 || *state.Alive != (*last.Delay > 0) {
		return time.Time{}, -1
	}
	return at, *last.Delay
}

type landingSignal struct {
	node string
	at   int64
}

// A concrete selection identifies one landing. A virtual Smart marker
// identifies only the set of possible members. Dependency checks can
// verify a common front, but a node observation requires a unique member.
func (p *recoveryGroup) landingChoices(idx *compiler.ReviewIndex, pool string) []string {
	if p.Fixed != "" || !p.ordinary() || !poolMatches(idx, pool, &p.proxyStats) {
		return nil
	}
	switch strings.ToLower(p.Type) {
	case "urltest", "fallback", "smart":
	default:
		return nil
	}
	if i := slices.Index(p.All, p.Now); i >= 0 {
		return p.All[i : i+1]
	}
	if strings.EqualFold(p.Type, "smart") && smartMarker(&p.proxyStats) {
		return p.All
	}
	return nil
}

func (p *recoverySample) landing(idx *compiler.ReviewIndex, pool, selected string, get func(string) []byte) bool {
	if readProxy(get, pool, p) != nil {
		return false
	}
	choices := p.landingChoices(idx, pool)
	if len(choices) != 1 {
		return false
	}
	p.Now = choices[0]
	return selected == "" || selected == p.Now
}

func landingEvidence(idx *compiler.ReviewIndex, pool, selected string, now int64, get func(string) []byte) landingSignal {
	var p, node recoverySample
	if !p.landing(idx, pool, selected, get) {
		return landingSignal{}
	}
	// Preserve the original weak-network signal for older controllers
	// without per-URL data. Never mix it with a URL-specific observation.
	legacy := idx.Weak && len(p.Extra) == 0 && p.TestURL == ""
	failed, d := p.result(compiler.RecoveryProbeURL, legacy)
	if d != 0 || readProxy(get, p.Now, &node) != nil || node.Fixed != "" || (len(node.Extra) == 0) != legacy {
		return landingSignal{}
	}
	at, ms := node.result(compiler.RecoveryProbeURL, legacy)
	if ms <= 0 || !at.After(failed) || at.Unix() > now || now-at.Unix() > 30 {
		return landingSignal{}
	}
	return landingSignal{node: p.Now, at: at.Unix()}
}

func availableFront(idx *compiler.ReviewIndex, node string, get func(string) []byte) bool {
	if group := idx.Fronts[node]; group != "" {
		order := idx.RecoveryFronts[group]
		if len(order) == 0 {
			return false
		}
		f := readFront(get, group, order)
		return f != nil && f.Fixed == "" && f.Now != "REJECT" && f.online()
	}
	return true
}

func confirmedLanding(idx *compiler.ReviewIndex, c mediaCandidate, now int64, get func(string) []byte) bool {
	if !availableFront(idx, c.wake, get) {
		return false
	}
	fresh := landingEvidence(idx, c.member, c.wake, now, get)
	return fresh.node == c.wake && fresh.at > c.budget.Seen
}
