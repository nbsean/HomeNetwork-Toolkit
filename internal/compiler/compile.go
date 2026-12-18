package compiler

import (
	"errors"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Validated is a compiled config that passed every invariant twice: once
// on the in-memory model and once on the model re-read from the generated
// text through the bounded YAML entry (I-5). Its fields are unexported, so
// no other package can construct or alter one; the zero value is refused
// by the staging writer. Only Compile returns a non-zero Validated.
type Validated struct {
	text          []byte
	intentSHA256  string
	secretsSHA256 string
	findings      []Finding
	stats         Stats
	ok            bool
}

// Stats is the structural summary used by render_report diffs.
type Stats struct {
	Groups  map[string]string `json:"groups"` // name -> member signature
	Proxies int               `json:"proxies"`
	Rules   map[string]int    `json:"rules"`
}

// Findings are the (warn/info) findings of a successful compile.
func (v Validated) Findings() []Finding { return append([]Finding{}, v.findings...) }

// Stats returns the structural summary.
func (v Validated) Stats() Stats { return v.stats }

// IntentSHA256 / SecretsSHA256 are the input digests the text derives from.
func (v Validated) IntentSHA256() string  { return v.intentSHA256 }
func (v Validated) SecretsSHA256() string { return v.secretsSHA256 }

// CompileError carries the fail findings of a refused compile.
type CompileError struct{ Findings []Finding }

func (e *CompileError) Error() string { return "v4 compile refused" }

// Compile turns a v4 mode (valid intent + vault) and the skeleton into a
// Validated config with an empty Env: an intent with inbound listeners is
// refused (no router addresses), and no core version is enforced.
func Compile(md Mode, skeleton []byte) (Validated, error) {
	return CompileEnv(md, skeleton, Env{})
}

// CompileEnv is Compile with the runtime input collected by sync. Any
// invariant failure, in memory or after re-parsing the text, is a
// *CompileError and nothing is returned. Without listeners the text is
// byte-identical to the listener-free compiler output.
func CompileEnv(md Mode, skeleton []byte, env Env) (Validated, error) {
	return compileEnv(md, skeleton, env, nil)
}

// An audit can use the structural model parsed during I-5 for identical
// on-disk bytes. It must never reuse the pre-render model or persist this
// reference across calls. Normal compilation retains no extra model.
type auditParse struct {
	published string
	text      []byte
	view      *model
}

func compileEnv(md Mode, skeleton []byte, env Env, audit *auditParse) (Validated, error) {
	if !md.V4() || md.Vault == nil || !regionsMatchIntent() {
		return Validated{}, ErrInvalidIntent
	}
	if fs := append(coreGate(md, env), smartGate(md, env)...); fs != nil {
		return Validated{}, &CompileError{fs}
	}
	doc := md.Intent.Doc
	p := newPlan(doc)
	p.lgbm = p.general["smart_lightgbm"] == true && env.CoreSmart == "yes"
	m := p.build()
	m.customSets = customSetSpecs(doc)
	rules := p.rules(doc, personalList(doc, md.Vault))
	m.setRules(rules, len(activeRoutes(doc)) > 0)
	block, bf := inboundBlock(doc, md.Vault, env, m)
	if hasFail(bf) {
		return Validated{}, &CompileError{bf}
	}
	m.pruneRegionGroups() // B1: after rules + sub-rules, before every check
	exp := p.expectOf()
	fs := append(checkModel(m, exp, ""), checkRuleOrder(rules)...)
	fs = append(fs, processModeOff(doc)...)
	if hasFail(fs) {
		return Validated{}, &CompileError{fs}
	}
	// A read-only audit does not probe the installed core. Try the
	// requested Smart rendering only if the applied manifest identifies
	// those exact bytes. A miss keeps the normal offline rendering.
	// Neither choice substitutes for I-5 or the live-file comparison.
	trySmart := audit != nil && audit.published != "" && !p.lgbm && p.general["smart_lightgbm"] == true
	if trySmart {
		p.lgbm = true
	}
	text, err := renderBlock(p, m, md.Vault, doc, string(skeleton), block)
	if trySmart && (err != nil || sha256Hex(text) != audit.published) {
		p.lgbm = false
		text, err = renderBlock(p, m, md.Vault, doc, string(skeleton), block)
	}
	if err != nil {
		return Validated{}, &CompileError{[]Finding{{"render", sevFail, "config"}}}
	}
	if rf := recheckDNS(text, exp, m.rules, m.subRules, &m.dns, audit); hasFail(rf) {
		return Validated{}, &CompileError{rf}
	}
	return Validated{text: text, intentSHA256: md.IntentSHA256, secretsSHA256: md.SecretsSHA256,
		findings: fs, stats: statsOf(m, rules), ok: true}, nil
}

func personalList(doc map[string]any, st *vault.Store) string {
	ref := asStr(doc["personal_ref"])
	if ref == "" {
		return ""
	}
	c, ok := st.Cred(ref)
	if !ok || c.Type != vault.TypeDomainList {
		return ""
	}
	return c.Value
}

// renderBlock renders the config with the inbound block appended last.
func renderBlock(p *plan, m *model, st *vault.Store, doc map[string]any, skel, block string) ([]byte, error) {
	base, err := injectSkeleton(skel, p.general, fakeIPFilters(doc), m.dns)
	if err != nil {
		return nil, err
	}
	e := &emitter{}
	// B1 (sync memory): one up-front buffer sized for the skeleton plus a
	// typical body, and no concatenated copy of the skeleton text.
	e.b.Grow(len(base) + 32<<10)
	e.b.WriteString(strings.TrimRight(base, "\n"))
	e.b.WriteString("\n\n")
	if err := e.proxies(p, st); err != nil {
		return nil, err
	}
	if err := e.providers(p, st); err != nil {
		return nil, err
	}
	e.groups(m, p)
	// Render the exact ordered rules and provider inventory checked above.
	if err := e.rules(m, st, p.pinned); err != nil {
		return nil, err
	}
	e.b.WriteString(block)
	if e.b.Len() > policy.MaxRuntimePolicyBytes {
		return nil, errors.New("config too large")
	}
	return e.b.Bytes(), nil // B1: the buffer itself, no full-text copy
}

func statsOf(m *model, rules []taggedRule) Stats {
	s := Stats{Groups: map[string]string{}, Proxies: len(m.proxies), Rules: map[string]int{}}
	for _, g := range m.groups {
		sig := g.typ + "|" + strings.Join(g.proxies, ",") + "|" + strings.Join(g.use, ",")
		s.Groups[g.name] = sha256Hex([]byte(sig))[:12]
	}
	for _, r := range rules {
		s.Rules[segName(r.seg)]++
	}
	return s
}

// recheck is I-5: re-parse the generated text through the bounded entry
// (4 MiB, aliases forbidden) and run the same checks on what was read
// back; the rules must also be exactly the ordered list that passed the
// C1-C10 check.
func recheck(text []byte, exp expect, want []string) []Finding {
	return recheckSubs(text, exp, want, nil)
}

// recheckSubs is recheck that also pins the re-read sub-rules.
func recheckSubs(text []byte, exp expect, want []string, subs map[string][]string) []Finding {
	return recheckDNS(text, exp, want, subs, nil, nil)
}

// recheckDNS is recheckSubs that also pins the re-read dns section to the
// in-memory one (nil skips the comparison, the invariants still run).
func recheckDNS(text []byte, exp expect, want []string, subs map[string][]string, dns *dnsModel, audit *auditParse) []Finding {
	root, err := policy.ParseBoundedYAML(text, policy.MaxRuntimePolicyBytes, 0)
	if err != nil || root.Kind != policy.YMap {
		return []Finding{{"i5_reparse", sevFail, "config"}}
	}
	m, ok := modelFromYAML(root)
	if !ok {
		return []Finding{{"i5_reparse", sevFail, "config"}}
	}
	fs := checkModel(m, exp, "")
	// Compare each rule in place. Joining would allocate two full copies
	// and collapse the distinction between a newline and a rule boundary.
	if !sameList(m.rules, want) {
		fs = append(fs, Finding{"i5_rules_drift", sevFail, "rules"})
	}
	if !subRulesEqual(m.subRules, subs) {
		fs = append(fs, Finding{"i5_rules_drift", sevFail, "sub-rules"})
	}
	if dns != nil && (!sameDNS(m.dns, *dns) || !sameList(m.dns.proxyServer, dns.proxyServer)) {
		fs = append(fs, Finding{"i5_dns_drift", sevFail, "dns"})
	}
	for i := range fs {
		if fs[i].Severity == sevFail {
			fs[i].Code = "i5_" + strings.TrimPrefix(fs[i].Code, "i5_")
		}
	}
	if audit != nil && !hasFail(fs) {
		*audit = auditParse{text: text, view: m}
	}
	return fs
}

// processModeOff (v2.1.0) warns when an enabled PROCESS-NAME rule cannot
// match because general.find_process_mode is off (non-blocking).
func processModeOff(doc map[string]any) []Finding {
	if asStr(asMap(doc["general"])["find_process_mode"]) != "off" {
		return nil
	}
	for i, r := range asList(doc["custom_rules"]) {
		if m := asMap(r); m["type"] == "PROCESS-NAME" && m["disabled"] != true {
			return []Finding{{"process_mode_off", sevWarn, "custom_rules[" + itoa(i) + "].type"}}
		}
	}
	return nil
}
