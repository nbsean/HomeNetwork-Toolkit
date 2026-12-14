// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"maps"
	"strings"
)

func activeRoutes(doc map[string]any) map[string]any {
	routes := asMap(doc["service_routes"])
	off := asMap(asMap(doc["general"])["disabled_rules"])
	if len(off) == 0 || len(routes) == 0 {
		return routes
	}
	routes = maps.Clone(routes)
	for id := range off {
		delete(routes, id)
	}
	return routes
}

var businessDefaults = map[string]string{
	"downloads": "LOW_COST", "downloads_extra": "LOW_COST", "ms_cdn": "DIRECT_FIRST", "apple_cdn": "DIRECT_FIRST", "steam_cn": "DIRECT_FIRST",
}

// Runtime references only. No external list is copied into the package.
var sukka = map[string][2]string{
	"sk_download":       {"domain", "domainset/download"},
	"sk_download_extra": {"classical", "non_ip/download"},
	"sk_apple":          {"domain", "domainset/apple_cdn"},
	"sk_microsoft":      {"classical", "non_ip/microsoft_cdn"},
	"sk_reject":         {"domain", "domainset/reject"},
}

// PublicProvider reports only names from the fixed catalog.
func PublicProvider(key string) bool {
	_, ok := sukka[key]
	return ok || key == "steam_cn"
}

const sukkaBase = "https://ruleset.skk.moe/Clash/"

// Only these two classical providers are domain predicates. Never infer
// DNS coverage for arbitrary user-provided classical or IP lists.
func (m *model) domainPolicy(key string) bool {
	return m.ruleSets[key] == "domain" || m.ruleSets[key] == "classical" && (key == "sk_download_extra" || key == "sk_microsoft")
}

func businessRules(rows []taggedRule, g, routes map[string]any) []taggedRule {
	parts := asMap(g["business_parts"])
	off := asMap(g["disabled_rules"])
	dest := func(m map[string]any, key, fallback string) string {
		if v := asStr(m[key]); v != "" {
			return resolveRuleTarget(v)
		}
		return fallback
	}
	out := make([]taggedRule, 0, len(rows)+10)
	add := func(t uint8, id, target string) {
		key := strings.TrimSuffix(id, "_domain")
		switch id {
		case "sk_microsoft":
			key = "@ms_cdn"
		case "sk_apple":
			key = "@apple_cdn"
		case "steam_cn":
			key = "@steam_cn"
		case "sk_download":
			key = "@downloads"
		case "sk_download_extra":
			key = "@downloads_extra"
		}
		if off[key] != true {
			out = append(out, taggedRule{t, "RULE-SET," + id + "," + target})
		}
	}
	part := func(k string) string { return dest(parts, k, resolveRuleTarget(businessDefaults[k])) }
	if g["sukka_reject"] == true && g["rule_profile"] != "minimal" && g["rule_profile"] != "no_adblock" {
		add(segAdblock, "sk_reject", "REJECT")
	}
	for _, id := range []string{"apple-update", "win-update"} {
		if routes[id] != nil {
			add(segDetail, id+"_domain", dest(routes, id, gCost))
		}
	}
	add(segCDN, "sk_microsoft", part("ms_cdn"))
	add(segCDN, "sk_apple", part("apple_cdn"))
	add(segCDN, "steam_cn", part("steam_cn"))
	add(segCDN, "apple-cn_domain", dest(routes, "apple-cn", gDirect1st))
	add(segFiles, "sk_download", part("downloads"))
	add(segFiles, "sk_download_extra", dest(parts, "downloads_extra", part("downloads")))
	for _, id := range []string{"apple-update", "win-update"} {
		if routes[id] == nil {
			add(segFiles, id+"_domain", gCost)
		}
	}
	for _, r := range rows {
		id := serviceID(r.text)
		switch id {
		case "apple-cn", "apple-update", "win-update":
			continue
		case "google-gemini", "github-copilot", "openai", "anthropic":
			r.seg = segDetail
		case "bilibili":
			if routes[id] == nil {
				r.seg = segCDN
			}
		}
		if r.seg == segDomesticSensitive {
			r.seg = segProtect
		}
		if r.seg == segDomesticApps && strings.HasPrefix(r.text, "DOMAIN") {
			r.seg = segCDN
		}
		out = append(out, r)
	}
	return out
}

// A shared source must have the same public URL, parser, refresh period
// and target. Never resolve secret references or expose a URL in a preview.
type SourceMatch struct {
	Index    int    `json:"index"`
	Provider string `json:"provider"`
	Reason   string `json:"reason"`
	Target   string `json:"target"`
}

func SourceMatches(doc map[string]any) map[int]SourceMatch {
	g := asMap(doc["general"])
	if g["business_rules"] != true || len(asList(doc["rule_sets"])) == 0 {
		return nil
	}
	targets := map[string]string{}
	for _, r := range businessRules(nil, g, activeRoutes(doc)) {
		if k := serviceID(r.text); sukka[k][0] != "" {
			targets[k] = inspectTarget(ruleTarget(r.text))
		}
	}
	sets := customSetSpecs(doc)
	var matches map[int]SourceMatch
	for i, x := range asList(doc["custom_rules"]) {
		r := asMap(x)
		if r["type"] != "RULE-SET" || r["disabled"] == true {
			continue
		}
		set := sets[customSetPrefix+asStr(r["value"])]
		if set.ref != "" || set.url == "" {
			continue
		}
		for key, src := range sukka {
			if set.url != sukkaBase+src[1]+".txt" {
				continue
			}
			to := targets[key]
			why := "shared"
			switch {
			case to == "":
				why = "inactive"
			case set.behavior != src[0] || set.format != "text" || r["no_resolve"] == true:
				why = "format"
			case r["target"] != to:
				why = "target"
			case set.interval != "43200":
				why = "interval"
			case set.behavior == "classical" && r["priority"] == "force":
				why = "priority"
			}
			if matches == nil {
				matches = map[int]SourceMatch{}
			}
			matches[i+1] = SourceMatch{i + 1, key, why, to}
		}
	}
	return matches
}

func sharedLine(r map[string]any, match SourceMatch) string {
	if match.Reason == "shared" {
		return "RULE-SET," + match.Provider + "," + resolveRuleTarget(asStr(r["target"]))
	}
	return customRule(r)
}

// ManagedRuleURL recognizes only fixed provider cache paths emitted by HomeNet.
// Never claim user-supplied lists, arbitrary MRS files or traversal paths.
func ManagedRuleURL(name string) string {
	if id, ok := strings.CutSuffix(name, ".txt"); ok {
		if v, found := sukka[id]; found {
			return sukkaBase + v[1] + ".txt"
		}
	}
	if id, ok := strings.CutSuffix(name, ".mrs"); ok && !strings.HasPrefix(id, customSetPrefix) {
		if v, found := providerSource(id); found {
			return ruleProviderBase + v[1] + ".mrs"
		}
	}
	return ""
}
