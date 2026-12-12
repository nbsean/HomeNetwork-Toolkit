// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"regexp"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v2.1.0 tidy (CLI only): a preview-first cleanup of an adopted intent.
//  1. public rule set URLs move from the vault into the intent (url);
//  2. community rule sets a built-in set already covers with the same
//     target are removed (closed table below);
//  3. reject rule sets move behind the built-in LAN / domestic tiers (late);
//  4. single-line custom rules whose every match already lands on the same
//     policy through a later rule are removed. The proof uses the core's own
//     data: GeoSite.dat for GEOSITE and the built-in rule sets (generated
//     from the same categories) and the cached custom rule set files. A rule
//     whose later rules cannot be read is kept.
// Only names, types, targets and public domains are reported.

// TidyInput is what the plan reads: the stored intent, the vault, the
// GeoSite.dat image and the cached custom rule set files (u-<id> -> bytes).
type TidyInput struct {
	Doc     map[string]any
	Vault   *vault.Store
	GeoSite []byte
	Sets    map[string][]byte
}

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
	Changed    bool           `json:"changed"`
}

// redundantSets: community rule set name prefixes a built-in set covers
// with the same target (DIRECT: private_domain; DIRECT_FIRST: the built-in
// Apple / Microsoft sets).
var redundantSets = [...][2]string{{"lan_", "DIRECT"}, {"apple_cdn", "DIRECT_FIRST"}, {"apple_cn", "DIRECT_FIRST"}, {"microsoft_cdn", "DIRECT_FIRST"}}

// Tidy computes the plan on a copy of the document.
func Tidy(in TidyInput) TidyPlan {
	doc := cloneJSON(in.Doc)
	var pl TidyPlan
	sets := asList(doc["rule_sets"])
	rules := asList(doc["custom_rules"])
	setTarget := map[string]string{}
	for _, r := range rules {
		if m := asMap(r); m["type"] == "RULE-SET" {
			setTarget[asStr(m["value"])] = asStr(m["target"])
		}
	}
	refs := map[string]int{}
	for _, s := range sets {
		if r := asStr(asMap(s)["url_ref"]); r != "" {
			refs[r]++
		}
	}
	drop := map[string]bool{}
	var keptSets []any
	for _, s := range sets {
		m := asMap(s)
		id := asStr(m["id"])
		red := false
		for _, x := range redundantSets {
			red = red || strings.HasPrefix(id, x[0]) && setTarget[id] == x[1]
		}
		if red {
			drop[id] = true
			pl.DropSets = append(pl.DropSets, id)
			if r := asStr(m["url_ref"]); r != "" {
				if refs[r]--; refs[r] == 0 {
					pl.DeleteRefs = append(pl.DeleteRefs, r)
				}
			}
			continue
		}
		if r := asStr(m["url_ref"]); r != "" && in.Vault != nil {
			if c, ok := in.Vault.Cred(r); ok && c.Type == vault.TypeURL && intent.PublicRuleSetURL(c.Value) {
				delete(m, "url_ref")
				m["url"] = c.Value
				pl.Inline = append(pl.Inline, id)
				if refs[r]--; refs[r] == 0 {
					pl.DeleteRefs = append(pl.DeleteRefs, r)
				}
			}
		}
		keptSets = append(keptSets, m)
	}
	var kept []any
	for _, r := range rules {
		m := asMap(r)
		if m["type"] == "RULE-SET" {
			id := asStr(m["value"])
			if drop[id] {
				continue
			}
			if strings.HasPrefix(id, "reject") && m["target"] == "REJECT" && m["late"] != true {
				m["late"] = true
				pl.Late = append(pl.Late, id)
			}
		}
		kept = append(kept, m)
	}
	if len(sets) > 0 {
		doc["rule_sets"] = keptSets
	}
	doc["custom_rules"] = kept
	pl.Doc = doc
	tidyRules(&pl, in)
	pl.Changed = len(pl.Inline)+len(pl.DropSets)+len(pl.Late)+len(pl.DropRules) > 0
	return pl
}

// tidyRule is one entry of the effective rule order for the proof.
type tidyRule struct {
	text    string // emitted rule
	ci      int    // custom_rules index (-1: built-in)
	typ     string // DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / SET (matchers) / OTHER
	target  string // group name
	ms      []domainMatcher
	unknown bool // matchers could not be read
	opaque  bool // known matchers plus entries that may capture more (regex, wildcard, logic, resolving IP)
}

func tidyRules(pl *TidyPlan, in TidyInput) {
	doc := pl.Doc
	p := newPlan(doc)
	tagged := p.rules(doc, "")
	// GeoSite categories needed: GEOSITE rules and built-in rule sets.
	var want []string
	for _, t := range tagged {
		f := strings.Split(t.text, ",")
		switch {
		case f[0] == "GEOSITE" && len(f) > 2:
			want = append(want, f[1])
		case f[0] == "RULE-SET" && len(f) > 2:
			if src, ok := providerSource(f[1]); ok && strings.HasPrefix(src[1], "geosite/") {
				want = append(want, strings.TrimPrefix(src[1], "geosite/"))
			}
		}
	}
	geo := geositeCategories(in.GeoSite, want)
	// map emitted custom rules back to custom_rules indexes (quicReject and
	// innerDownload are first; disabled rules are not emitted; late ones keep their order).
	cust := asList(doc["custom_rules"])
	textIdx := map[string][]int{}
	for i, r := range cust {
		m := asMap(r)
		if m["disabled"] == true {
			continue
		}
		t := customRule(m)
		textIdx[t] = append(textIdx[t], i)
	}
	var eff []tidyRule
	for _, t := range tagged[2:] { // rule 0 (QUIC) and the inner download rule
		ci := -1
		if ix := textIdx[t.text]; (t.seg == segCustom || t.seg == segAdblock) && len(ix) > 0 {
			ci, textIdx[t.text] = ix[0], ix[1:]
		}
		eff = append(eff, effRule(t.text, ci, geo, in.Sets))
	}
	removed := map[int]bool{}
	for k := len(eff) - 1; k >= 0; k-- {
		r := eff[k]
		if r.ci < 0 {
			continue
		}
		m := asMap(cust[r.ci])
		row := TidyRule{Index: r.ci, Type: asStr(m["type"]), Value: asStr(m["value"]), Target: asStr(m["target"])}
		if r.typ == "OTHER" || r.unknown || len(r.ms) != 1 || m["type"] == "RULE-SET" || m["type"] == "GEOSITE" {
			continue // IP / process / port rules and rule sets are never proven redundant here
		}
		ok, why := coveredLater(r, eff[k+1:], removed)
		if ok {
			removed[r.ci] = true
			row.Reason = why
			pl.DropRules = append([]TidyRule{row}, pl.DropRules...)
		} else if why != "" {
			row.Reason = why
			pl.Kept = append([]TidyRule{row}, pl.Kept...)
		}
	}
	if len(removed) > 0 {
		var out []any
		for i, r := range cust {
			if !removed[i] {
				out = append(out, r)
			}
		}
		doc["custom_rules"] = out
	}
}

func effRule(text string, ci int, geo map[string][]domainMatcher, sets map[string][]byte) tidyRule {
	f := strings.Split(text, ",")
	r := tidyRule{text: text, ci: ci, target: ruleTarget(text), typ: "OTHER"}
	noResolve := strings.HasSuffix(text, ",no-resolve")
	switch {
	case len(f) < 3:
	case !noResolve && (f[0] == "IP-CIDR" || f[0] == "IP-CIDR6" || f[0] == "GEOIP" || f[0] == "IP-ASN"):
		// a resolving IP rule can capture a domain after its lookup
		r.typ, r.unknown = "SET", true
	case f[0] == "DOMAIN":
		r.typ, r.ms = "SET", []domainMatcher{{'f', f[1]}}
	case f[0] == "DOMAIN-SUFFIX":
		r.typ, r.ms = "SET", []domainMatcher{{'s', f[1]}}
	case f[0] == "DOMAIN-KEYWORD":
		r.typ, r.ms = "SET", []domainMatcher{{'k', f[1]}}
	case f[0] == "GEOSITE":
		ms, ok := geo[strings.ToLower(f[1])]
		r.typ, r.ms, r.unknown = "SET", ms, !ok
	case f[0] == "RULE-SET":
		r.typ = "SET"
		if src, ok := providerSource(f[1]); ok {
			if !strings.HasPrefix(src[1], "geosite/") {
				r.typ = "OTHER" // built-in ip sets are no-resolve
				if !noResolve {
					r.typ, r.unknown = "SET", true
				}
				break
			}
			ms, ok := geo[strings.TrimPrefix(src[1], "geosite/")]
			r.ms, r.unknown = ms, !ok
		} else if b, ok := sets[f[1]]; ok {
			r.ms, r.opaque = setMatchers(b)
		} else {
			r.unknown = true
		}
	}
	return r
}

// setMatchers reads a cached text / yaml rule set: classical lines
// (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD), domain lines ("+.x" / ".x"
// suffix, "x" full); other lines are ignored (they cannot match a domain
// rule's space). yaml payload items are unquoted the same way.
func setMatchers(b []byte) (out []domainMatcher, opaque bool) {
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		ln = strings.Trim(strings.TrimPrefix(ln, "- "), `"'`)
		if ln == "" || ln[0] == '#' || strings.HasSuffix(ln, ":") {
			continue
		}
		f := strings.Split(ln, ",")
		switch {
		case len(f) >= 2 && f[0] == "DOMAIN":
			out = append(out, domainMatcher{'f', strings.ToLower(f[1])})
		case len(f) >= 2 && f[0] == "DOMAIN-SUFFIX":
			out = append(out, domainMatcher{'s', strings.ToLower(f[1])})
		case len(f) >= 2 && f[0] == "DOMAIN-KEYWORD":
			out = append(out, domainMatcher{'k', strings.ToLower(f[1])})
		case len(f) >= 2 && f[0] == "DOMAIN-REGEX":
			out = append(out, domainMatcher{'?', strings.Join(f[1:], ",")})
		case len(f) >= 2 && f[0] == "DOMAIN-WILDCARD":
			out = append(out, domainMatcher{'w', strings.ToLower(f[1])})
		case len(f) >= 2 && (strings.HasPrefix(f[0], "DOMAIN-") || f[0] == "GEOSITE" || f[0] == "AND" || f[0] == "OR" || f[0] == "NOT" || f[0] == "SUB-RULE"):
			opaque = true // regex / wildcard / logic: may capture more
		case len(f) >= 2 && (f[0] == "IP-CIDR" || f[0] == "IP-CIDR6" || f[0] == "GEOIP" || f[0] == "IP-ASN" || f[0] == "IP-SUFFIX"):
			opaque = opaque || len(f) < 3 || f[len(f)-1] != "no-resolve" // resolving IP line
		case len(f) >= 2 && strings.Contains(f[0], "-"):
		case strings.HasPrefix(ln, "+.") || strings.HasPrefix(ln, "."):
			out = append(out, domainMatcher{'s', strings.ToLower(strings.TrimLeft(ln, "+."))})
		case !strings.ContainsAny(ln, " ,/:"):
			out = append(out, domainMatcher{'f', strings.ToLower(ln)})
		}
	}
	return out, opaque
}

// wildMatch: Mihomo DOMAIN-WILDCARD semantics (* any run, ? one character).
func wildMatch(p, s string) bool {
	if p == "" {
		return s == ""
	}
	switch p[0] {
	case '*':
		for i := 0; i <= len(s); i++ {
			if wildMatch(p[1:], s[i:]) {
				return true
			}
		}
		return false
	case '?':
		return s != "" && wildMatch(p[1:], s[1:])
	}
	return s != "" && s[0] == p[0] && wildMatch(p[1:], s[1:])
}

// coveredLater: the first later rule that matches the whole space of r
// decides; an earlier one that captures part of it with another target, or
// whose content is unknown with another target, keeps r.
func coveredLater(r tidyRule, later []tidyRule, removed map[int]bool) (bool, string) {
	x := r.ms[0]
	for _, s := range later {
		if s.ci >= 0 && removed[s.ci] || s.typ != "SET" {
			continue
		}
		if s.unknown {
			if s.target != r.target {
				return false, "unknown_before_cover"
			}
			continue
		}
		full, part := coverage(x, s.ms)
		part = part || s.opaque
		switch {
		case full && s.target == r.target:
			return true, "covered_by:" + ruleName(s)
		case full:
			return false, "target_differs:" + ruleName(s)
		case part && s.target != r.target:
			return false, "partly_routed_by:" + ruleName(s)
		}
	}
	return false, ""
}

func ruleName(s tidyRule) string {
	f := strings.Split(s.text, ",")
	if s.ci >= 0 {
		return "custom:" + f[0] + "," + f[1]
	}
	return "builtin:" + f[0] + "," + f[1]
}

// coverage of matcher x by ms: full = every domain x matches is matched;
// part = some are.
func coverage(x domainMatcher, ms []domainMatcher) (full, part bool) {
	under := func(d, parent string) bool { return d == parent || strings.HasSuffix(d, "."+parent) }
	for _, m := range ms {
		switch m.kind {
		case 's':
			if under(x.v, m.v) {
				return true, true
			}
			if x.kind == 's' && strings.HasSuffix(m.v, "."+x.v) {
				part = true
			}
		case 'f':
			if m.v == x.v && x.kind == 'f' {
				return true, true
			}
			if x.kind == 's' && under(m.v, x.v) {
				part = true
			}
		case 'k':
			if x.kind != 'k' && strings.Contains(x.v, m.v) {
				return true, true
			}
		case '?': // regex: tested on the name itself and on one subdomain
			if re, err := regexp.Compile(m.v); err != nil || re.MatchString(x.v) || re.MatchString("x0."+x.v) {
				part = true
			}
		case 'w':
			// a wildcard (* any run, ? one char) can only match names with as
			// many labels as it has dots unless a * spans dots; it overlaps x
			// when its literal tail is x itself or under x (suffix), or when
			// it matches x exactly (full).
			tail := m.v[strings.LastIndexAny(m.v, "*?")+1:]
			if wildMatch(m.v, x.v) {
				part = true
			}
			if x.kind == 's' && (under(strings.TrimPrefix(tail, "."), x.v) || strings.HasSuffix(x.v, tail)) {
				part = true
			}
		}
	}
	return false, part
}

// cloneJSON deep-copies a decoded JSON value.
func cloneJSON(m map[string]any) map[string]any {
	var c func(x any) any
	c = func(x any) any {
		switch v := x.(type) {
		case map[string]any:
			o := make(map[string]any, len(v))
			for k, e := range v {
				o[k] = c(e)
			}
			return o
		case []any:
			o := make([]any, len(v))
			for i, e := range v {
				o[i] = c(e)
			}
			return o
		}
		return x
	}
	return c(m).(map[string]any)
}
