// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// TidyRule is one single-line custom rule of the report.
type TidyRule struct {
	Index  int    `json:"index"`
	Type   string `json:"type"`
	Value  string `json:"value"`
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// TidyPlan is the preview (and, applied, the new document).
type TidyPlan struct {
	Doc        map[string]any `json:"-"`
	DeleteRefs []string       `json:"-"`
	Inline     []string       `json:"inline"`
	DropSets   []string       `json:"drop_sets"`
	Late       []string       `json:"late"`
	DropRules  []TidyRule     `json:"drop_rules"`
	Kept       []TidyRule     `json:"kept"`
	Low        bool           `json:"low_memory"`
	Partial    bool           `json:"partial"`
	Changed    bool           `json:"changed"`
}

// Tidy uses the same bounded inspection and effective order as the Web UI.
// A current cache hit alone cannot prove that two independently updated
// sources will keep matching. Never change priority or infer a source by ID.
func Tidy(ctx context.Context, cur intent.Loaded, st *vault.Store, low bool, read CacheReader) TidyPlan {
	// All other sections, including potentially large node lists, are
	// read-only. Copy the root and only the rule sets we actually edit.
	doc := maps.Clone(cur.Doc)
	pl := TidyPlan{Doc: doc, Low: low}
	sets := asList(doc["rule_sets"])
	rules := asList(doc["custom_rules"])
	// Even a public-looking URL might also be an airport or panel credential.
	// Inline only URLs used exclusively by rule sets. Retire each ref once.
	refs := map[string]int{}
	for _, s := range sets {
		if ref := asStr(asMap(s)["url_ref"]); ref != "" {
			refs[ref]++
		}
	}
	for _, u := range cur.Uses {
		if !strings.HasSuffix(u.Path, ".url_ref") {
			delete(refs, u.Ref)
		}
	}
	if len(refs) > 0 {
		sets = append([]any(nil), sets...)
		doc["rule_sets"] = sets
	}
	for i, s := range sets {
		m := asMap(s)
		ref := asStr(m["url_ref"])
		if refs[ref] <= 0 || st == nil {
			continue
		}
		if c, ok := st.Cred(ref); ok && c.Type == vault.TypeURL && intent.PublicRuleSetURL(c.Value) {
			m = maps.Clone(m)
			sets[i] = m
			delete(m, "url_ref")
			m["url"] = c.Value
			pl.Inline = append(pl.Inline, asStr(m["id"]))
			if refs[ref]--; refs[ref] == 0 {
				pl.DeleteRefs = append(pl.DeleteRefs, ref)
			}
		}
	}
	if len(rules) == 0 {
		pl.Changed = len(pl.Inline) > 0
		return pl
	}
	use := ruleSetUses(rules)
	sources := SourceMatches(cur.Doc)
	// A personal list or an inferred GeoSite category can never authorize
	// removal. Skip those reads and indexes, including all MRS conversions.
	// Only the Web's full inspection needs them to find advisory overlaps.
	cache := map[string]bool{}
	for i, src := range sources {
		if !low && src.Reason == "shared" && use[asStr(asMap(rules[i-1])["value"])] == 1 {
			cache[src.Provider+".txt"] = true
		}
	}
	findings, partial := InspectLocalRules(ctx, cur.Doc, low, func(name string) []byte {
		if cache[name] {
			return read(name)
		}
		return nil
	}, nil)
	pl.Partial = partial
	low = low || ctx.Err() != nil
	kept := make([]any, 0, len(rules))
	for i, x := range rules {
		m := asMap(x)
		r := TidyRule{Index: i, Type: asStr(m["type"]), Value: asStr(m["value"]), Target: asStr(m["target"])}
		f := &findings[i]
		var remove bool
		remove, r.Reason = tidyAction(rules, use, sources, i, f, low)
		if remove {
			if r.Type == "RULE-SET" {
				pl.DropSets = append(pl.DropSets, r.Value)
			}
			pl.DropRules = append(pl.DropRules, r)
			continue
		}
		kept = append(kept, x)
		if r.Reason == "none" && partial {
			r.Reason = "unverified"
		}
		if r.Reason != "none" {
			pl.Kept = append(pl.Kept, r)
		}
	}
	if len(pl.DropSets) > 0 {
		out := make([]any, 0, len(sets)-len(pl.DropSets))
		for _, x := range sets {
			if !slices.Contains(pl.DropSets, asStr(asMap(x)["id"])) {
				out = append(out, x)
			}
		}
		doc["rule_sets"] = out
	}
	doc["custom_rules"] = kept
	pl.Changed = len(pl.Inline)+len(pl.DropRules) > 0
	return pl
}

func ruleSetUses(rules []any) map[string]int {
	use := map[string]int{}
	for _, x := range rules {
		if m := asMap(x); m["type"] == "RULE-SET" {
			use[asStr(m["value"])]++ // include disabled and differently routed references
		}
	}
	return use
}

// SuggestTidy applies the CLI's conservative defaults to Web findings.
// Manual selections still require the normal preview and a second click.
func SuggestTidy(doc map[string]any, rows []RuleFinding, sources map[int]SourceMatch, low bool) {
	rules := asList(doc["custom_rules"])
	use := ruleSetUses(rules)
	for i := range rows {
		rows[i].Suggest, _ = tidyAction(rules, use, sources, i, &rows[i], low)
	}
}

func tidyAction(rules []any, use map[string]int, sources map[int]SourceMatch, i int, f *RuleFinding, low bool) (bool, string) {
	m := asMap(rules[i])
	kind, target := asStr(m["type"]), asStr(m["target"])
	switch {
	case m["disabled"] == true:
	case kind == "RULE-SET" && use[asStr(m["value"])] > 1:
		return false, "multiple_references"
	case f.Kind == "conflict":
		for _, hit := range f.Matches {
			if hit.DNS && hit.Target == target {
				return false, "dns_differs"
			}
		}
	case m["dns_target"] != nil:
		return false, "manual_dns"
	case kind == "RULE-SET":
		src := sources[i+1]
		if src.Reason == "shared" && !low && !f.Limited {
			for _, h := range f.Matches {
				if h.Peer == 0 && h.Service == src.Provider && h.Earlier && h.Full && !h.DNS && h.Target == target {
					return true, "shared:" + src.Provider
				}
			}
		}
		return false, "source_unverified"
	case f.Kind == "duplicate":
		return true, f.Kind
	case !low && f.Kind == "covered" && !f.Limited && (kind == "DOMAIN" || kind == "DOMAIN-SUFFIX"):
		// A literal may be subsumed by an earlier literal, never by a
		// cached provider or by a later lower-priority rule.
		for _, h := range f.Matches {
			if h.Peer > 0 && h.Full && h.Earlier && !h.DNS && h.Target == target && asMap(rules[h.Peer-1])["type"] == "DOMAIN-SUFFIX" {
				return true, f.Kind
			}
		}
	}
	return false, f.Kind
}

func domainKind(kind string) byte {
	switch kind {
	case "DOMAIN":
		return 'f'
	case "DOMAIN-SUFFIX":
		return 's'
	case "DOMAIN-KEYWORD":
		return 'k'
	}
	return 0
}

// setMatchers reads a cached text / yaml rule set: classical lines
// (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD), domain lines ("+.x" / ".x"
// suffix, "x" full); other lines are ignored (they cannot match a domain
// rule's space). yaml payload items are unquoted the same way.
func setMatchers(b []byte) (out []domainMatcher, opaque bool) {
	for ln := range strings.Lines(string(b)) {
		ln = strings.TrimSpace(ln)
		ln = strings.Trim(strings.TrimPrefix(ln, "- "), `"'`)
		if ln == "" || ln[0] == '#' || strings.HasSuffix(ln, ":") {
			continue
		}
		// Keep the entire regex payload (including commas). Other matchers
		// use only the first value. No split slice per cache line.
		kind, tail, hasValue := strings.Cut(ln, ",")
		value, _, hasFlag := strings.Cut(tail, ",")
		switch k := domainKind(kind); {
		case hasValue && k != 0:
			out = append(out, domainMatcher{k, strings.ToLower(value)})
		case hasValue && kind == "DOMAIN-REGEX":
			out = append(out, domainMatcher{'?', tail})
		case hasValue && kind == "DOMAIN-WILDCARD":
			out = append(out, domainMatcher{'w', strings.ToLower(value)})
		case hasValue && (strings.HasPrefix(kind, "DOMAIN-") || kind == "GEOSITE" || kind == "AND" || kind == "OR" || kind == "NOT" || kind == "SUB-RULE"):
			opaque = true
		case hasValue && (kind == "IP-CIDR" || kind == "IP-CIDR6" || kind == "GEOIP" || kind == "IP-ASN" || kind == "IP-SUFFIX"):
			opaque = opaque || !hasFlag || !strings.HasSuffix(tail, ",no-resolve")
		case hasValue && strings.Contains(kind, "-"):
		case strings.HasPrefix(ln, "+.") || strings.HasPrefix(ln, "."):
			out = append(out, domainMatcher{'s', strings.ToLower(strings.TrimLeft(ln, "+."))})
		case !strings.ContainsAny(ln, " ,/:"):
			out = append(out, domainMatcher{'f', strings.ToLower(ln)})
		}
	}
	return out, opaque
}
