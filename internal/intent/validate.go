// Package intent owns the v4 intent.json document: model, normalization,
// cross-section validation, the schema migration chain with cold backups,
// the v3 import, the ProtocolSpec registry and the capabilities payload.
// intent.json never holds a credential: every secret is a reference into
// the vault, and every string is scanned for credential-like content.
package intent

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// RefLookup resolves a credential reference to its stored type.
type RefLookup interface {
	TypeOf(ref string) (string, bool)
}

// RefUse is one reference made by the intent: path, ref name, wanted type.
type RefUse struct {
	Path, Ref, Type string
}

var (
	reID       = regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`)
	reSafeKey  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	reGeo      = regexp.MustCompile(`^[A-Za-z0-9_!.@-]{1,64}$`)
	reToolName = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)
	reToolDeny = regexp.MustCompile(`(?i)(write|exec|run|shell|delete|remove|update|create|set|put|post|patch|kill|restart|reboot|upload|install|terminal|command|cmd|deploy)`)
)

// validator accumulates findings and the reference set while it builds the
// normalized document.
type validator struct {
	errs     vault.ValidationErrors
	lookup   RefLookup
	uses     []RefUse
	ids      map[string]bool
	airports map[string]bool
	nodes    map[string]bool
	pools    map[string]bool
	schema   int
}

func newValidator(lookup RefLookup) *validator {
	return &validator{lookup: lookup, ids: map[string]bool{}, airports: map[string]bool{}, nodes: map[string]bool{}, pools: map[string]bool{}}
}

func (v *validator) add(path, code string) {
	v.errs = append(v.errs, vault.FieldError{Path: path, Code: code})
}

// object asserts a JSON object and rejects keys outside allowed. Unknown
// key names are echoed only when they are plain identifiers.
func (v *validator) object(path string, x any, allowed ...string) (map[string]any, bool) {
	m, ok := x.(map[string]any)
	if !ok {
		v.add(path, vault.CodeType)
		return nil, false
	}
	set := map[string]bool{}
	for _, a := range allowed {
		set[a] = true
	}
	var unknown []string
	for k := range m {
		if !set[k] {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	for _, k := range unknown {
		v.add(join(path, safeKey(k)), vault.CodeUnknownKey)
	}
	return m, true
}

func safeKey(k string) string {
	if reSafeKey.MatchString(k) {
		return k
	}
	return "*"
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func idx(path string, i int) string { return path + "[" + strconv.Itoa(i) + "]" }

// sensitive is the zero-sensitive gate for every stored string.
func sensitive(s string) bool { return redact.Sensitive(s) || redact.Redact(s) != s }

// str validates a string: trimmed, non-empty, at most max bytes, no
// control characters, nothing credential-like.
func (v *validator) str(path string, x any, max int) (string, bool) {
	s, ok := x.(string)
	if !ok {
		v.add(path, vault.CodeType)
		return "", false
	}
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		v.add(path, vault.CodeRequired)
	case len(s) > max:
		v.add(path, vault.CodeRange)
	case vault.HasControl(s):
		v.add(path, vault.CodePattern)
	case sensitive(s):
		v.add(path, vault.CodeSensitive)
	default:
		return s, true
	}
	return "", false
}

func (v *validator) enum(path string, x any, values ...string) (string, bool) {
	s, ok := v.str(path, x, 64)
	if !ok {
		return "", false
	}
	for _, e := range values {
		if s == e {
			return s, true
		}
	}
	v.add(path, vault.CodeEnum)
	return "", false
}

// integer accepts JSON integers only (no fraction, no exponent).
func (v *validator) integer(path string, x any, lo, hi int) (int, bool) {
	var n int64
	var err error
	switch t := x.(type) {
	case json.Number:
		n, err = strconv.ParseInt(t.String(), 10, 64)
	case int:
		n = int64(t)
	case int64:
		n = t
	default:
		v.add(path, vault.CodeType)
		return 0, false
	}
	if err != nil {
		v.add(path, vault.CodeType)
		return 0, false
	}
	if n < int64(lo) || n > int64(hi) {
		v.add(path, vault.CodeRange)
		return 0, false
	}
	return int(n), true
}

func (v *validator) boolean(path string, x any) (bool, bool) {
	b, ok := x.(bool)
	if !ok {
		v.add(path, vault.CodeType)
	}
	return b, ok
}

// array asserts a JSON array with lo..hi items.
func (v *validator) array(path string, x any, lo, hi int) ([]any, bool) {
	a, ok := x.([]any)
	if !ok {
		v.add(path, vault.CodeType)
		return nil, false
	}
	if len(a) < lo || len(a) > hi {
		v.add(path, vault.CodeCount)
		return nil, false
	}
	return a, true
}

// id validates an ID and enforces file-wide uniqueness.
func (v *validator) id(path string, x any) (string, bool) {
	s, ok := v.str(path, x, 16)
	if !ok {
		return "", false
	}
	if !reID.MatchString(s) {
		v.add(path, vault.CodePattern)
		return "", false
	}
	if v.ids[s] {
		v.add(path, vault.CodeDuplicate)
		return "", false
	}
	v.ids[s] = true
	return s, true
}

// ref validates a credential reference of the wanted type. nullable allows
// a JSON null (returned as nil).
func (v *validator) ref(path string, x any, want string, nullable bool) any {
	if x == nil && nullable {
		return nil
	}
	s, ok := v.str(path, x, 32)
	if !ok {
		return nil
	}
	if !vault.RefRE.MatchString(s) {
		v.add(path, vault.CodePattern)
		return nil
	}
	v.uses = append(v.uses, RefUse{Path: path, Ref: s, Type: want})
	if v.lookup != nil {
		got, found := v.lookup.TypeOf(s)
		switch {
		case !found:
			v.add(path, vault.CodeRefMissing)
		case got != want:
			v.add(path, vault.CodeRefType)
		}
	}
	return s
}

// member checks that a string names an entry of set (ref_missing otherwise).
func (v *validator) member(path string, x any, set map[string]bool) (string, bool) {
	s, ok := v.str(path, x, 16)
	if !ok {
		return "", false
	}
	if !set[s] {
		v.add(path, vault.CodeRefMissing)
		return "", false
	}
	return s, true
}

// optional returns m[key] and whether the key is present.
func optional(m map[string]any, key string) (any, bool) {
	x, ok := m[key]
	return x, ok
}

// Result is the outcome of validating an intent document.
type Result struct {
	Doc       map[string]any // normalized document (defaults applied)
	Errors    vault.ValidationErrors
	Uses      []RefUse
	SchemaNew bool // schema_version above this build (unsupported)
}

// Validate checks a decoded intent document (numbers as json.Number or int)
// against the closed schema. lookup resolves credential references; nil
// skips the vault cross-check (structure-only validation).
func Validate(doc any, lookup RefLookup) Result {
	v := newValidator(lookup)
	out := v.document(doc)
	res := Result{Errors: v.errs, Uses: v.uses, SchemaNew: v.schema > SchemaVersion}
	if len(v.errs) == 0 {
		res.Doc = out
	}
	if res.Errors == nil {
		res.Errors = vault.ValidationErrors{}
	}
	return res
}

func (v *validator) document(doc any) map[string]any {
	m, ok := v.object("", doc, topKeys...)
	if !ok {
		return nil
	}
	out := map[string]any{"schema_version": SchemaVersion}
	if x, has := optional(m, "schema_version"); has {
		if n, ok := v.integer("schema_version", x, 1, 1<<30); ok {
			v.schema = n
			if n > SchemaVersion {
				v.add("schema_version", vault.CodeRange)
			}
		}
	}
	if x, has := optional(m, "revision"); has {
		v.integer("revision", x, 0, 1<<30)
	}
	gen := v.generalScalars(m["general"], hasKey(m, "general"))
	out["airports"] = v.airportList(m["airports"], hasKey(m, "airports"))
	out["self_nodes"] = v.nodeList(m["self_nodes"], hasKey(m, "self_nodes"))
	out["self_pools"] = v.poolList(m["self_pools"], hasKey(m, "self_pools"))
	v.generalPools(gen)
	out["general"] = gen
	out["sensitive"] = v.sensitiveSection(m["sensitive"], hasKey(m, "sensitive"))
	out["custom_rules"] = v.ruleList(m["custom_rules"], hasKey(m, "custom_rules"), gen["find_process_mode"] != "off")
	tunnels, nets := v.tunnelList(m["tunnels"], hasKey(m, "tunnels"))
	out["tunnels"] = tunnels
	out["personal_ref"] = nil
	if x, has := optional(m, "personal_ref"); has {
		out["personal_ref"] = v.ref("personal_ref", x, vault.TypeDomainList, true)
	}
	out["inbound"] = v.inboundSection(m["inbound"], hasKey(m, "inbound"), nets)
	out["nezha"] = v.nezhaSection(m["nezha"], hasKey(m, "nezha"))
	return out
}

func hasKey(m map[string]any, k string) bool {
	_, ok := m[k]
	return ok
}
