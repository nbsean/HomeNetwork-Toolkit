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
// sections (groups, self nodes and their dialers, providers, rules) and
// must itself satisfy I-1..I-4. Findings name the drifted section only.
func VerifyRuntime(renderedPath, runtimePath string, md Mode) []Finding {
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
		{"proxy-groups", groupSig(ren), groupSig(run)},
		{"proxies", proxySig(ren), proxySig(run)},
		{"proxy-providers", providerSig(ren), providerSig(run)},
		{"rules", strings.Join(ren.rules, "\n"), strings.Join(run.rules, "\n")},
	} {
		if s.a != s.b {
			out = append(out, Finding{"runtime_drift", sevFail, s.name})
		}
	}
	exp := expect{sensitive: map[string]bool{}}
	if md.V4() {
		exp = newPlan(md.Intent.Doc).expectOf()
	}
	return append(out, checkModel(run, exp, "runtime.")...)
}

func groupSig(m *model) string {
	var b strings.Builder
	for _, g := range m.groups {
		b.WriteString(g.name + "|" + g.typ + "|" + strings.Join(g.proxies, ",") + "|" + strings.Join(g.use, ",") + "\n")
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

// ErrFindings returns the findings carried by a compile error.
func ErrFindings(err error) []Finding { return compileFindings(err) }

// Discard removes a staged generation that failed the core precheck.
func Discard(dir string, m Manifest) {
	if cur, err := Active(dir); err == nil && cur.GenerationID == m.GenerationID {
		_ = platform.RemoveRegularFile(filepath.Join(dir, activeName))
	}
	if ValidGenerationID(m.GenerationID) {
		_ = os.RemoveAll(filepath.Join(dir, "generations", m.GenerationID))
	}
}
