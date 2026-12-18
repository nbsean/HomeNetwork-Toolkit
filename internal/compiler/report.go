package compiler

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"sort"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// audit_v4 and render_report payloads. Both are read-only: no write, no
// child process. Findings carry {code, severity, path} only.

// Paths are the locations the read-only reports inspect.
type Paths struct {
	Etc, Staging, ConfigDir, Share, RunDir string
}

// DefaultPaths resolves the production locations from the environment.
func DefaultPaths() Paths {
	env := platform.LoadCLIEnv()
	return Paths{Etc: platform.EtcDir(), Staging: StagingDir(env.StagingDir), ConfigDir: env.ConfigDir,
		Share: platform.ShareDir(), RunDir: platform.TaskRunDir()}
}

func (p Paths) skeleton() string { return filepath.Join(p.Share, "openclash", SkeletonName) }

func modeFindings(md Mode) []Finding {
	out := []Finding{}
	for _, e := range md.Errors {
		out = append(out, Finding{Code: "intent_" + e.Code, Severity: sevFail, Path: e.Path})
	}
	return out
}

// GenerationState is derived from the same manifests as apply. A matching
// published file is not proof of the current in-memory controller state.
func GenerationState(p Paths, md Mode) (string, string) {
	state, stage := "unknown", "none"
	if m, e := Active(p.Staging); e == nil {
		stage = "stale"
		if _, err := VerifyStaged(p.Staging, m.GenerationID, md); err == nil {
			stage = "ready"
		}
	}
	if m, e := Applied(p.Staging); e == nil {
		state = AppliedState(p, md, m)
	}
	return state, stage
}

// AppliedState checks the running generation without loading unrelated staged drafts.
func AppliedState(p Paths, md Mode, m Manifest) string {
	matches := func(m Manifest) bool {
		return md.V4() && m.IntentSHA256 == md.IntentSHA256 && m.SecretsSHA256 == md.SecretsSHA256
	}
	var state string
	digest, err := platform.RegularSHA256(ConfigPath(p.ConfigDir), policy.MaxRuntimePolicyBytes)
	switch {
	case err != nil:
		state = "unknown"
	case digest != m.ConfigSHA256:
		state = "drift"
	case !matches(m):
		state = "pending"
	default:
		state = "applied"
	}
	return state
}

// Audit builds the audit_v4 body.
func Audit(p Paths) map[string]any {
	md := DetectMode(p.Etc)
	body := map[string]any{"ok": true, "mode": md.Kind, "pass": false, "intent_drift": false, "generation_id": nil}
	var fs []Finding
	switch md.Kind {
	case ModeUnmanaged:
		fs = []Finding{{Code: "unmanaged", Severity: sevInfo, Path: "intent"}}
	case ModeInvalid:
		fs = modeFindings(md)
	default:
		fs = auditConfig(p, md, body)
		body["pass"] = !hasFail(fs)
	}
	body["findings"], body["summary"] = fs, summarize(fs)
	return body
}

func auditConfig(p Paths, md Mode, body map[string]any) []Finding {
	fs := []Finding{}
	var parsed auditParse
	if asMap(md.Intent.Doc["general"])["smart_lightgbm"] == true {
		// Only a rendering hint. Read the current generation again next
		// to the deployed config, in case an apply finished during compile.
		if hint, err := Applied(p.Staging); err == nil {
			parsed.published = hint.ConfigSHA256
		}
	}
	skel, err := LoadSkeleton(p.skeleton())
	if err != nil {
		fs = append(fs, Finding{"skeleton_missing", sevFail, "skeleton"})
	} else if _, err := compileEnv(md, skel, auditEnv, &parsed); err != nil {
		fs = append(fs, compileFindings(err)...)
	}
	applied, aerr := Applied(p.Staging)
	if aerr == nil {
		body["generation_id"] = applied.GenerationID
		body["intent_drift"] = applied.IntentSHA256 != md.IntentSHA256 || applied.SecretsSHA256 != md.SecretsSHA256
	} else {
		fs = append(fs, Finding{"not_applied", sevInfo, "generation"})
	}
	return append(fs, liveFindings(ConfigPath(p.ConfigDir), applied, aerr == nil, md, parsed)...)
}

func compileFindings(err error) []Finding {
	if ce, ok := err.(*CompileError); ok {
		return ce.Findings
	}
	return []Finding{{"compile", sevFail, "config"}}
}

// liveFindings re-checks the deployed v4 config: digest drift against the
// applied generation and the I-1..I-4 invariants on what is on disk.
func liveFindings(path string, applied Manifest, hasApplied bool, md Mode, parsed auditParse) []Finding {
	b, err := platform.ReadRegularFile(path, policy.MaxRuntimePolicyBytes)
	if err != nil {
		if hasApplied {
			return []Finding{{"config_missing", sevFail, "config"}}
		}
		return nil
	}
	var out []Finding
	if hasApplied && sha256Hex(b) != applied.ConfigSHA256 {
		out = append(out, Finding{"config_drift", sevFail, "config"})
	}
	// Always read the live regular file and check the generation digest.
	// Even a one-byte difference requires an independent bounded parse.
	m := parsed.view
	if m == nil || !bytes.Equal(b, parsed.text) {
		root, err := policy.ParseBoundedYAML(b, policy.MaxRuntimePolicyBytes, 0)
		if err != nil || root.Kind != policy.YMap {
			return append(out, Finding{"config_unparsable", sevFail, "config"})
		}
		var ok bool
		if m, ok = modelFromYAML(root); !ok {
			return append(out, Finding{"config_unparsable", sevFail, "config"})
		}
	}
	p := newPlan(md.Intent.Doc)
	return append(out, checkModel(m, p.expectOf(), "live.")...)
}

func summarize(fs []Finding) map[string]any {
	var fail, warn, info int
	for _, f := range fs {
		switch f.Severity {
		case sevFail:
			fail++
		case sevWarn:
			warn++
		case sevInfo:
			info++
		}
	}
	return map[string]any{"fail": fail, "warn": warn, "info": info}
}

// Report builds the render_report body for the active generation, or for
// the generation bound to taskID when given. ok=false bodies carry a code.
func Report(p Paths, taskID string) map[string]any {
	md := DetectMode(p.Etc)
	if md.Kind != ModeV4 {
		return map[string]any{"ok": false, "code": "E_VALIDATION", "mode": md.Kind, "findings": modeFindings(md)}
	}
	cur, err := Active(p.Staging)
	if err != nil {
		return map[string]any{"ok": false, "code": "E_NOT_FOUND"}
	}
	if taskID != "" {
		gen, ok := TaskGeneration(p.RunDir, taskID)
		if !ok {
			return map[string]any{"ok": false, "code": "E_NOT_FOUND"}
		}
		if gen != cur.GenerationID {
			return map[string]any{"ok": false, "code": "E_STALE", "detail_code": "stale_generation"}
		}
	}
	before, _ := Applied(p.Staging)
	fs := append([]Finding{}, cur.Findings...)
	if cur.IntentSHA256 != md.IntentSHA256 || cur.SecretsSHA256 != md.SecretsSHA256 {
		fs = append(fs, Finding{"stale_generation", sevFail, "generation"})
	}
	body := map[string]any{
		"mode": ModeV4, "generation_id": cur.GenerationID, "intent_sha256": cur.IntentSHA256,
		"secrets_sha256": cur.SecretsSHA256, "compiler_version": cur.CompilerVersion,
		"diff": diffStats(before.Stats, cur.Stats), "findings": fs, "can_apply": !hasFail(fs),
	}
	b, _ := json.Marshal(body)
	body["report_sha256"] = sha256Hex(b)
	return body
}

func countDiff(before, after int) map[string]any {
	return map[string]any{"before": before, "after": after, "delta": after - before}
}

func diffStats(a, b Stats) map[string]any {
	added, removed, modified := []string{}, []string{}, []string{}
	for n, sig := range b.Groups {
		old, ok := a.Groups[n]
		switch {
		case !ok:
			added = append(added, n)
		case old != sig:
			modified = append(modified, n)
		}
	}
	for n := range a.Groups {
		if _, ok := b.Groups[n]; !ok {
			removed = append(removed, n)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(modified)
	rules := make([]map[string]any, 0, segCount)
	for s := uint8(1); s <= segCount; s++ {
		n := segNames[s]
		row := countDiff(a.Rules[n], b.Rules[n])
		row["segment"] = n
		rules = append(rules, row)
	}
	return map[string]any{
		"groups":  map[string]any{"added": added, "removed": removed, "modified": modified},
		"proxies": countDiff(a.Proxies, b.Proxies),
		"rules":   rules,
	}
}
