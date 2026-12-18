// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"bytes"
	"path/filepath"
	"strconv"
	"testing"
)

// BenchmarkAuditStages exercises synthetic, published configurations on
// local storage. Each stage is measured independently. Only Full includes
// every file read, all gates, stats and report generation.
func BenchmarkAuditStages(b *testing.B) {
	for _, n := range []int{0, 128} {
		b.Run("ExtraRules"+strconv.Itoa(n), func(b *testing.B) {
			doc := fixtureDoc()
			for i := 0; i < n; i++ {
				doc["custom_rules"] = append(asList(doc["custom_rules"]), map[string]any{
					"type": "DOMAIN", "value": "r" + strconv.Itoa(i) + ".example", "target": "pool:main",
				})
			}
			base := b.TempDir()
			p := Paths{Etc: writeFixture(b, doc), Share: repoRoot(b),
				Staging: filepath.Join(base, "staging", "v4"), ConfigDir: filepath.Join(base, "config")}
			benchAuditStages(b, p)
		})
	}
}

func benchAuditStages(b *testing.B, p Paths) {
	md := DetectMode(p.Etc)
	skel, err := LoadSkeleton(p.skeleton())
	if err != nil {
		b.Fatal(err)
	}
	var parsed auditParse
	v, err := compileEnv(md, skel, auditEnv, &parsed)
	if err != nil || parsed.view == nil {
		b.Fatal("fixture did not pass compilation", err)
	}
	man, err := Stage(p.Staging, v)
	if err != nil {
		b.Fatal(err)
	}
	staged, err := VerifyStaged(p.Staging, man.GenerationID, md)
	path := ConfigPath(p.ConfigDir)
	if err != nil || Promote(staged, path) != nil || MarkApplied(p.Staging, staged) != nil {
		b.Fatal("fixture was not published")
	}
	doc := md.Intent.Doc
	build := func() (*plan, *model, []taggedRule, string) {
		q := newPlan(doc)
		m := q.build()
		m.customSets = customSetSpecs(doc)
		rules := q.rules(doc, personalList(doc, md.Vault))
		m.setRules(rules, len(activeRoutes(doc)) > 0)
		block, fs := inboundBlock(doc, md.Vault, auditEnv, m)
		if hasFail(fs) {
			b.Fatal("fixture inbound failed")
		}
		m.pruneRegionGroups()
		return q, m, rules, block
	}
	q, m, rules, block := build()
	exp := q.expectOf()
	render := func() ([]byte, error) { return renderBlock(q, m, md.Vault, doc, string(skel), block) }
	if text, err := render(); err != nil || !bytes.Equal(text, v.text) {
		b.Fatal("stage fixture drifted from the real compiler")
	}
	measure := func(name string, fn func() bool) {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if !fn() {
					b.Fatal("audit stage failed")
				}
			}
		})
	}
	measure("DetectMode", func() bool { return DetectMode(p.Etc).V4() })
	measure("PlanRulesDNS", func() bool {
		_, built, _, _ := build()
		return len(built.rules) == len(m.rules)
	})
	measure("CheckModel", func() bool {
		return !hasFail(checkModel(m, exp, "")) && !hasFail(checkRuleOrder(rules)) && !hasFail(processModeOff(doc))
	})
	measure("Render", func() bool { _, err := render(); return err == nil })
	measure("ReparseI5", func() bool {
		return !hasFail(recheckDNS(v.text, exp, m.rules, m.subRules, &m.dns, &auditParse{}))
	})
	measure("Live", func() bool {
		a, err := Applied(p.Staging)
		return err == nil && !hasFail(liveFindings(path, a, true, md, parsed))
	})
	measure("Full", func() bool { return Audit(p)["pass"] == true })
}
