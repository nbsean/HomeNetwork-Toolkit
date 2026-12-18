// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	_ "embed"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

//go:embed service_revision.txt
var serviceRevision string

// Keep the intent intact. Elide only explicit same-target pairs in the
// emitted configuration, and only when no earlier exception is displaced.
// The DNS builder and provider list both consume the resulting rules.
func compactServices(rules []taggedRule, routes map[string]any, pinned map[string]bool) []taggedRule {
	if len(routes) < 2 {
		return rules
	}
	type match struct{ id, target string }
	list := make([]match, len(rules))
	for i, r := range rules {
		if r.seg != segChosen && (r.seg < segDomesticApps || r.seg > segGeneral) {
			continue
		}
		kind, payload, target, ok := ruleFields(r.text)
		if !ok {
			continue
		}
		id := ""
		switch {
		case r.seg == segDomesticApps && (kind == "DOMAIN" || kind == "DOMAIN-SUFFIX"):
			id = "@domestic"
		case r.seg == segAdblock && kind == "RULE-SET" && payload == "ads_domain":
			id = "@ads"
		case kind == "RULE-SET" && strings.HasSuffix(payload, "_domain") && !strings.HasPrefix(payload, customSetPrefix):
			id = strings.TrimSuffix(payload, "_domain")
		case r.seg == segGeneral && kind == "RULE-SET" && payload == "telegram_ip" && strings.HasSuffix(r.text, ",no-resolve"):
			// An IP-only rule cannot match a domain-only request without resolving it.
			id = "@ip"
		}
		list[i] = match{id, target}
	}
	out := rules[:0]
	for i, current := range list {
		omit := false
		if _, explicit := routes[current.id]; explicit && current.target != "REJECT" {
			for j, next := range list[i+1:] {
				if next.id == "" {
					break
				} // late custom rules and unknown types are barriers
				if current.target != next.target {
					if intent.ServiceOverlaps(current.id, next.id) {
						break
					}
					continue
				}
				if _, explicit := routes[next.id]; explicit && intent.ServiceCovers(next.id, current.id) {
					// Pin the covering set and every intermediate domain set
					// whose disjointness was required to remove the child.
					for _, m := range list[i+1 : i+j+2] {
						if m.target == current.target && m.id != next.id {
							continue
						}
						switch m.id {
						case "@ads":
							pinned["ads_domain"] = true
						case "@ip", "@domestic":
						default:
							pinned[m.id+"_domain"] = true
						}
					}
					omit = true
					break
				}
			}
		}
		if !omit {
			out = append(out, rules[i])
		}
	}
	return out
}
