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

// Keep business-rule order, switch keys and default exits together.
// The preview and emitted rules must agree about the inherited download exit.
type businessPart struct{ key, provider, target string }

const cdnPartCount = 3

var businessParts = [...]businessPart{
	{"ms_cdn", "sk_microsoft", "DIRECT_FIRST"},
	{"apple_cdn", "sk_apple", "DIRECT_FIRST"},
	{"steam_cn", "steam_cn", "DIRECT_FIRST"},
	{"downloads", "sk_download", "LOW_COST"},
	{"downloads_extra", "sk_download_extra", "LOW_COST"},
}

func (p businessPart) destination(parts map[string]any) string {
	if v := asStr(parts[p.key]); v != "" {
		return v
	}
	if p.key == "downloads_extra" {
		if v := asStr(parts["downloads"]); v != "" {
			return v
		}
	}
	return p.target
}

// Runtime references only. No external list is copied into the package.
var sukka = providerTable{
	{"sk_download", "domain", "domainset/download"},
	{"sk_download_extra", "classical", "non_ip/download"},
	{"sk_apple", "domain", "domainset/apple_cdn"},
	{"sk_microsoft", "classical", "non_ip/microsoft_cdn"},
	{"sk_reject", "domain", "domainset/reject"},
}

// PublicProvider reports only names from the fixed catalog.
func PublicProvider(key string) bool {
	_, ok := sukka.lookup(key)
	return ok || key == "steam_cn"
}

const sukkaBase = "https://ruleset.skk.moe/Clash/"

// Only these two classical providers are domain predicates. Never infer
// DNS coverage for arbitrary user-provided classical or IP lists.
func (m *model) domainPolicy(key string) bool {
	return domainPolicy(key, m.ruleSets[key])
}

func domainPolicy(key, behavior string) bool {
	return behavior == "domain" || behavior == "classical" && (key == "sk_download_extra" || key == "sk_microsoft")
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
	add := func(t uint8, id, key, target string) {
		if off[key] != true {
			out = append(out, taggedRule{t, "RULE-SET," + id + "," + target})
		}
	}
	if g["sukka_reject"] == true && g["rule_profile"] != "minimal" && g["rule_profile"] != "no_adblock" {
		add(segAdblock, "sk_reject", "sk_reject", "REJECT")
	}
	for _, id := range []string{"apple-update", "win-update"} {
		if routes[id] != nil {
			add(segDetail, id+"_domain", id, dest(routes, id, gCost))
		}
	}
	// apple-cn remains between the CDN and file tiers, even if an entire
	// tier is disabled. It belongs to the service catalog, not business_parts.
	for _, p := range businessParts[:cdnPartCount] {
		add(segCDN, p.provider, "@"+p.key, resolveRuleTarget(p.destination(parts)))
	}
	add(segCDN, "apple-cn_domain", "apple-cn", dest(routes, "apple-cn", gDirect1st))
	for _, p := range businessParts[cdnPartCount:] {
		add(segFiles, p.provider, "@"+p.key, resolveRuleTarget(p.destination(parts)))
	}
	for _, id := range []string{"apple-update", "win-update"} {
		if routes[id] == nil {
			add(segFiles, id+"_domain", id, gCost)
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
		k := serviceID(r.text)
		if _, ok := sukka.lookup(k); ok {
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
		for _, src := range sukka {
			key := src.name
			if set.url != sukkaBase+src.path+".txt" {
				continue
			}
			to := targets[key]
			why := "shared"
			switch {
			case to == "":
				why = "inactive"
			case set.behavior != src.behavior || set.format != "text" || r["no_resolve"] == true:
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
		if v, found := sukka.lookup(id); found {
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
