package compiler

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// VerifyRuntime is the v4 runtime policy check run after apply: the config
// the core actually loaded must carry exactly the published policy
// sections (groups, self nodes and their dialers, providers, rules, the
// OpenClash-stable dns fields) and
// must itself satisfy I-1..I-4. Findings name the drifted section only.
// smartOK (OpenClash Smart on, read by the caller like the v3 verifier)
// tolerates exactly one rewrite: see smartRewrite.
func VerifyRuntime(renderedPath, runtimePath string, md Mode, smartOK bool) []Finding {
	load := func(p string) (*model, bool) {
		b, err := platform.ReadRegularFile(p, policy.MaxRuntimePolicyBytes)
		if err != nil {
			return nil, false
		}
		root, err := policy.ParseBoundedYAML(b, policy.MaxRuntimePolicyBytes, policy.MaxYAMLAliases)
		if err != nil || root.Kind != policy.YMap {
			return nil, false
		}
		return modelFromYAML(root)
	}
	ren, ok1 := load(renderedPath)
	run, ok2 := load(runtimePath)
	if !ok1 || !ok2 {
		return []Finding{{"runtime_config_unreadable", sevFail, "config"}}
	}
	var out []Finding
	for _, s := range []struct{ name, a, b string }{
		{"proxy-groups", groupSig(ren, nil), groupSig(run, smartBase(ren, smartOK))},
		{"proxies", proxySig(ren), proxySig(run)},
		{"proxy-providers", providerSig(ren), providerSig(run)},
		{"rules", strings.Join(ren.rules, "\n"), strings.Join(run.rules, "\n")},
	} {
		if s.a != s.b {
			out = append(out, Finding{"runtime_drift", sevFail, s.name})
		}
	}
	// R6: the dns fields OpenClash never rewrites (dnsSig).
	if dnsSig(ren.dns) != dnsSig(run.dns) {
		out = append(out, Finding{"runtime_drift", sevFail, "dns"})
	}
	// OpenClash may append to proxy-server-nameserver (yml_change.sh:913-931):
	// it is neither compared nor checked on the runtime copy.
	run.dns.proxyServer = nil
	exp := expect{sensitive: map[string]bool{}}
	if md.V4() {
		exp = newPlan(md.Intent.Doc).expectOf()
	}
	return append(out, checkModel(run, exp, "runtime.")...)
}

// smartBase is the rendered model the runtime groups may be read against
// when Smart is on (nil = exact comparison).
func smartBase(ren *model, smartOK bool) *model {
	if smartOK {
		return ren
	}
	return nil
}

// smartRewrite reports the only tolerated group drift: OpenClash Smart
// rewrites the type of a rendered url-test/load-balance group to smart
// (yml_rules_change.sh, auto_smart_switch). The rendered group at the same
// index must carry the same name; members, use, order and count still go
// through the byte-exact signature. fallback/select never qualify, and the
// two self node groups are excluded by name as well.
func smartRewrite(base *model, i int, g group) bool {
	if base == nil || i >= len(base.groups) || g.typ != "smart" || g.name == gSelfDirect || g.name == gSelfRelay {
		return false
	}
	r := base.groups[i]
	return r.name == g.name && (r.typ == "url-test" || r.typ == "load-balance")
}

func groupSig(m, base *model) string {
	var b strings.Builder
	for i, g := range m.groups {
		typ := g.typ
		if smartRewrite(base, i, g) {
			typ = base.groups[i].typ
		}
		b.WriteString(g.name + "|" + typ + "|" + strings.Join(g.proxies, ",") + "|" + strings.Join(g.use, ",") + "\n")
	}
	return b.String()
}

func proxySig(m *model) string {
	var b strings.Builder
	for _, p := range m.proxies {
		b.WriteString(p.name + "|" + p.dialer + "\n")
	}
	return b.String()
}

func providerSig(m *model) string {
	var names []string
	for n, p := range m.providers {
		names = append(names, n+"|"+p.exclude+"|"+boolWord(p.lazy))
	}
	sort.Strings(names)
	return strings.Join(names, "\n")
}

func boolWord(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// FailCodes renders the fail findings as "code@path" tokens for logs (no
// values ever appear in a finding).
func FailCodes(fs []Finding) string {
	var out []string
	for _, f := range fs {
		if f.Severity == sevFail {
			out = append(out, f.Code+"@"+f.Path)
		}
	}
	return strings.Join(out, ",")
}

// WarnCodes is the sorted, unique set of warn finding codes (B4 task
// result warn_codes; codes only, never a path or value).
func WarnCodes(fs []Finding) []string {
	seen, out := map[string]bool{}, []string{}
	for _, f := range fs {
		if f.Severity == sevWarn && !seen[f.Code] {
			seen[f.Code] = true
			out = append(out, f.Code)
		}
	}
	sort.Strings(out)
	return out
}

// ErrFindings returns the findings carried by a compile error.
func ErrFindings(err error) []Finding { return compileFindings(err) }

// Discard removes a staged generation that failed the core precheck.
func Discard(dir string, m Manifest) {
	dir = PendingDir(dir)
	if cur, err := Active(dir); err == nil && cur.GenerationID == m.GenerationID {
		_ = platform.RemoveRegularFile(filepath.Join(dir, activeName))
	}
	if ValidGenerationID(m.GenerationID) {
		_ = os.RemoveAll(filepath.Join(dir, "generations", m.GenerationID))
	}
}
