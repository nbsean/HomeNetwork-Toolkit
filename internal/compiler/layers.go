// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"maps"
	"sort"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

// The original ten counters remain comparable across both layouts.
const (
	segSystem uint8 = segCount + 1 + iota
	segChosen
	segNormal
	segExtra
	segChina
)

var layerStats = map[uint8]uint8{segSystem: segCustom, segChosen: segGeneral, segNormal: segCustom, segExtra: segCustom, segChina: segGeneral}
var layerRank = map[uint8]uint8{
	segSystem: 1, segTunnel: 2, segLAN: 3, segCustom: 4, segPersonal: 5, segAdblock: 6,
	segChosen: 7, segNormal: 8, segDomesticSensitive: 9, segDomesticApps: 10,
	segSensitive: 11, segGeneral: 12, segExtra: 13, segChina: 14, segFinal: 15,
}

func customTier(m map[string]any, layered bool) uint8 {
	if layered {
		switch m["priority"] {
		case "force":
			return segCustom
		case "extra":
			return segExtra
		}
		if m["late"] == true {
			return segExtra
		}
		return segNormal
	}
	if m["late"] == true || m["priority"] == "extra" {
		return segAdblock
	}
	return segCustom
}

func serviceID(line string) string {
	rest, ok := strings.CutPrefix(line, "RULE-SET,")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, ",")
	if name == "telegram_ip" {
		return "telegram"
	}
	return strings.TrimSuffix(name, "_domain")
}

// Start from the existing profile-filtered list. Stable ordering preserves
// every tie, including list order within each tier and Telegram's IP rule.
func layerRules(base []taggedRule, doc, routes map[string]any) []taggedRule {
	out := make([]taggedRule, 0, len(base))
	for _, x := range asList(doc["custom_rules"]) {
		r := asMap(x)
		if r["disabled"] != true {
			out = append(out, taggedRule{customTier(r, true), customRule(r)})
		}
	}
	for i, r := range base {
		switch {
		case i < 2:
			r.seg = segSystem
		case r.seg == segCustom || r.seg == segAdblock && r.text != "RULE-SET,ads_domain,REJECT":
			continue
		case r.seg == segGeneral && (strings.HasPrefix(r.text, "RULE-SET,cn_domain,") || strings.HasPrefix(r.text, "RULE-SET,cn_ip,")):
			r.seg = segChina
		case r.seg == segDomesticApps || r.seg == segSensitive || r.seg == segGeneral:
			id := serviceID(r.text)
			if id != "" {
				if routes[id] != nil {
					r.seg = segChosen
				} else {
					// A parent takeover requires confirmation. Until accepted the
					// narrower built-in child retains its own default exit.
					for parent := range routes {
						if intent.ServiceCovers(parent, id) {
							r.seg = segChosen
							break
						}
					}
				}
			}
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.seg == segChosen && b.seg == segChosen {
			return intent.ServiceRank(serviceID(a.text)) < intent.ServiceRank(serviceID(b.text))
		}
		return layerRank[a.seg] < layerRank[b.seg]
	})
	return out
}

// OrderPreview exposes positions and stable public IDs only. No personal
// domains, rule payloads or endpoint credentials leave the compiler.
func OrderPreview(doc map[string]any, findings []RuleFinding) map[string]any {
	before := maps.Clone(doc)
	g := maps.Clone(asMap(doc["general"]))
	g["layered_rules"] = g["layered_rules"] != true
	before["general"] = g
	index := func(d map[string]any) map[string]int {
		rows, _ := inspectRows(d)
		result := map[string]int{}
		for i, r := range rows {
			id := serviceID(r.text)
			switch {
			case r.id > 0:
				id = "#" + itoa(r.id)
			case id == "ads":
				id = "@ads"
			case id == "" || !intent.KnownService(id):
				continue
			}
			if result[id] == 0 {
				result[id] = i + 3
			}
		}
		return result
	}
	a, b := index(before), index(doc)
	// A position change alone says nothing about the winner. Mark only
	// overlapping pairs present in both layouts whose relative order flips.
	for _, f := range findings {
		id := "#" + itoa(f.Index)
		for i := range f.Matches {
			m := &f.Matches[i]
			peer := m.Service
			if peer == "ads" {
				peer = "@ads"
			}
			if m.Peer != 0 {
				peer = "#" + itoa(m.Peer)
			}
			m.Reordered = a[id] > 0 && b[id] > 0 && a[peer] > 0 && b[peer] > 0 && (a[id] < a[peer]) != (b[id] < b[peer])
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			a[k] = 0
		}
	}
	moves := map[string][2]int{}
	for k, i := range a {
		if i != b[k] {
			moves[k] = [2]int{i, b[k]}
		}
	}
	return map[string]any{"moves": moves, "dns_changed": RuleDNSChanged(before, doc)}
}
