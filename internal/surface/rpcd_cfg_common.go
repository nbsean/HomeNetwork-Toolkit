package surface

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/inbound"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Shared rpcd wrapper for the v4 configuration methods (intent_* and
// secret_*). The 8 earlier methods keep their own entry code unchanged.
// Every v4 method goes through callCfg: bounded stdin (64 KiB), exact
// string-only ubus_rpc_session stripping, a closed parameter whitelist with
// types, the {ok, code, ...} envelope, a closed error code set that never
// echoes input values, and an output guard that refuses any response
// string the redactor would change. Write methods hold
// $HOMENET_ETC/.cfg.lock (non-blocking); read methods write nothing and
// spawn nothing. This file must not import txn or task.

// RPC error codes used by the v4 methods (closed set).
const (
	codeInvalidParam      = "E_INVALID_PARAM"
	codeValidation        = "E_VALIDATION"
	codeConflict          = "E_CONFLICT"
	codeInUse             = "E_IN_USE"
	codeSchemaUnsupported = "E_SCHEMA_UNSUPPORTED"
	codeNotFound          = "E_NOT_FOUND"
	codeBusy              = "E_BUSY"
	codeInternal          = "E_INTERNAL"
)

const maxCfgInput = 64 << 10

// paramKind is the declared type of one method parameter.
type paramKind uint8

const (
	kindString paramKind = iota + 1
	kindInt
	kindObject
	kindArray // T-C V2-4: nezha_import nodes
	kindBool  // boolean parameter (e.g. renew force, web config enabled)
)

type paramSpec struct {
	name     string
	kind     paramKind
	required bool
}

type cfgMethod struct {
	name   string
	params []paramSpec
	write  bool
	run    func(p map[string]any) map[string]any
}

var secretParams = []paramSpec{
	{"ref", kindString, true}, {"type", kindString, true}, {"value", kindString, false}, {"fields", kindObject, false},
}

// Keep the small method and parameter tables in static data. Empty parameter
// lists still advertise an empty object and reject any supplied parameter.
var cfgMethods = []cfgMethod{
	{name: "intent_get", run: runIntentGet},
	{name: "secret_list", run: runSecretList},
	{name: "intent_set", write: true, run: runIntentSet, params: []paramSpec{
		{"base_revision", kindInt, true}, {"intent", kindObject, true}}},
	{name: "secret_set", write: true, run: runSecretSet, params: secretParams},
	{name: "secret_batch", write: true, run: runSecretBatch, params: []paramSpec{
		{"items", kindArray, true}, {"rotate", kindObject, false}, {"initial", kindObject, false}}},
	{name: "secret_delete", write: true, run: runSecretDelete, params: []paramSpec{{"ref", kindString, true}}},
}

// Use one registry for both dispatch and the advertised rpcd interface.
// Parameter validation still uses the original typed, closed whitelists.
var cfgTables = [][]cfgMethod{
	cfgMethods, cfgReportMethods, cfgNezhaMethods, cfgWebMethods,
	cfgAdoptMethods, cfgSubMethods, cfgInboundMethods,
}

func lookupCfg(m string) (*cfgMethod, bool) {
	for _, table := range cfgTables {
		for i := range table {
			if table[i].name == m {
				return &table[i], true
			}
		}
	}
	return nil, false
}

// rpcd uses example JSON values to advertise blobmsg types. Required and
// optional fields have the same type and remain distinct in readCfgParams.
func paramSignature(params []paramSpec) map[string]any {
	out := make(map[string]any, len(params))
	for _, p := range params {
		switch p.kind {
		case kindString:
			out[p.name] = "string"
		case kindInt:
			out[p.name] = 0
		case kindObject:
			out[p.name] = map[string]any{}
		case kindArray:
			out[p.name] = []any{}
		case kindBool:
			out[p.name] = true
		default:
			panic("unknown rpcd parameter type")
		}
	}
	return out
}

func addCfgSignatures(sig map[string]any, table []cfgMethod) {
	for _, spec := range table {
		sig[spec.name] = paramSignature(spec.params)
	}
}

// callCfg is the single entry of every v4 method (exit 0 on every result).
func callCfg(method string) int {
	spec, found := lookupCfg(method)
	if !found {
		return emitError(method, "E_USAGE", "unsupported_method")
	}
	p, ok := readCfgParams(os.Stdin, spec.params)
	if !ok {
		return emitCfg(method, cfgErr(codeInvalidParam))
	}
	return emitCfg(method, spec.run(p))
}

// readCfgParams decodes the bounded stdin, strips the string session key
// and applies the typed whitelist. Any violation is a single false result
// (the caller reports E_INVALID_PARAM without echoing anything).
func readCfgParams(r io.Reader, spec []paramSpec) (map[string]any, bool) {
	raw, err := io.ReadAll(io.LimitReader(r, maxCfgInput+1))
	if len(raw) > maxCfgInput {
		drainStdin()
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	t := bytes.TrimSpace(raw)
	m := map[string]any{}
	if len(t) != 0 && string(t) != "null" {
		v, err := intent.DecodeJSON(t)
		obj, isObj := v.(map[string]any)
		if err != nil || !isObj {
			return nil, false
		}
		m = obj
	}
	if !stripParamSession(m) {
		return nil, false
	}
	return m, validParams(m, spec)
}

func stripParamSession(m map[string]any) bool {
	if s, has := m[rpcSessionKey]; has {
		if _, isStr := s.(string); !isStr {
			return false
		}
		delete(m, rpcSessionKey)
	}
	return true
}

func validParams(m map[string]any, spec []paramSpec) bool {
	for k, v := range m {
		var kind paramKind // Zero is invalid, so unknown names always fail.
		for _, p := range spec {
			if p.name == k {
				kind = p.kind
				break
			}
		}
		if !kindOK(kind, v) {
			return false
		}
	}
	for _, p := range spec {
		if _, has := m[p.name]; p.required && !has {
			return false
		}
	}
	return true
}

func kindOK(k paramKind, v any) bool {
	switch k {
	case kindString:
		_, ok := v.(string)
		return ok
	case kindInt:
		n, ok := v.(json.Number)
		if !ok {
			return false
		}
		_, err := n.Int64()
		return err == nil
	case kindObject:
		_, ok := v.(map[string]any)
		return ok
	case kindArray:
		_, ok := v.([]any)
		return ok
	case kindBool:
		_, ok := v.(bool)
		return ok
	}
	return false
}

// cfgErr builds a failure body; errs is attached for E_VALIDATION.
// v1.6.0 byte budget: kept out of line (called from many sites; inlining
// copies cost several KiB of router binary).
//
//go:noinline
func cfgErr(code string, errs ...vault.FieldError) map[string]any {
	out := map[string]any{"ok": false, "code": code}
	if code == codeValidation {
		if errs == nil {
			errs = []vault.FieldError{}
		}
		out["errors"] = errs
	}
	return out
}

func cfgValidation(errs vault.ValidationErrors) map[string]any {
	return cfgErr(codeValidation, capErrors(errs)...)
}

// A single invalid field has the same public shape in the CLI and rpcd.
func cfgFieldError(path, code string) map[string]any {
	return cfgErr(codeValidation, vault.FieldError{Path: path, Code: code})
}

// capErrors keeps at most 64 findings so the response stays bounded.
func capErrors(errs vault.ValidationErrors) []vault.FieldError {
	if len(errs) > 64 {
		errs = errs[:64]
	}
	return errs
}

// emitCfg applies the output guard and writes the envelope.
func emitCfg(method string, body map[string]any) int {
	body["method"] = method
	if _, has := body["ok"]; !has {
		body["ok"] = true
	}
	out, ok := guardMethod(method, body)
	if !ok {
		out = map[string]any{"ok": false, "code": codeInternal, "method": method}
	}
	writeJSON(out)
	return 0
}

// exemptPaths is the single registry of guardOutput exemptions: method
// name -> the one top-level JSON path whose content may carry client
// credentials (the one-time rotate result and the export bundle). Every
// other field of those responses is guarded as usual; the exempt value is
// still refused when it holds a PEM "PRIVATE KEY" marker or any server
// private key byte. Nothing else (logs, stderr, task, render_report,
// audit_v4) is ever exempt.
var exemptPaths = map[string]string{
	"inbound_rotate": "one_time_client",
	"inbound_export": "export_bundle",
}

// exemptSecretsKey carries the server private values a method knows about
// to the guard; it is removed before anything is serialized.
const exemptSecretsKey = "\x00server_secrets"

// guardMethod is guardOutput plus the exemptPaths rule for method.
func guardMethod(method string, body map[string]any) (map[string]any, bool) {
	secrets, _ := body[exemptSecretsKey].([]string)
	delete(body, exemptSecretsKey)
	path := exemptPaths[method]
	ex, has := body[path]
	if path != "" {
		delete(body, path)
	}
	out, ok := guardOutput(body)
	if !ok || !has || path == "" {
		return out, ok && !has
	}
	b, err := json.Marshal(ex)
	if err != nil {
		return nil, false
	}
	v, err := intent.DecodeJSON(b)
	if err != nil {
		return nil, false
	}
	var flat strings.Builder
	stringsOf(v, &flat)
	if inbound.HasPrivate(flat.String(), secrets) {
		return nil, false
	}
	out[path] = v
	return out, true
}

// guardOutput round-trips the body through JSON and requires every string
// (keys included) to be unchanged by the redactor: anything credential-like
// fails the whole response closed.
func guardOutput(body map[string]any) (map[string]any, bool) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, false
	}
	v, err := intent.DecodeJSON(b)
	m, isObj := v.(map[string]any)
	if err != nil || !isObj || !redactIdentity(withoutPublicSets(m)) {
		return nil, false
	}
	return m, true
}

// withoutPublicSets (v2.1.0) is a shallow view of body whose intent.rule_sets
// entries drop a url that intent.PublicRuleSetURL accepts: the only URL an
// output may carry, and only at that path. Every other string is unchanged.
func withoutPublicSets(m map[string]any) map[string]any {
	doc, _ := m["intent"].(map[string]any)
	sets, _ := doc["rule_sets"].([]any)
	if len(sets) == 0 {
		return m
	}
	cp := make([]any, len(sets))
	for i, x := range sets {
		e, _ := x.(map[string]any)
		if u, ok := e["url"].(string); ok && intent.PublicRuleSetURL(u) {
			c := maps.Clone(e)
			delete(c, "url")
			x = c
		}
		cp[i] = x
	}
	d := maps.Clone(doc)
	d["rule_sets"] = cp
	o := maps.Clone(m)
	o["intent"] = d
	return o
}

func redactIdentity(v any) bool {
	switch x := v.(type) {
	case string:
		return redact.Redact(x) == x
	case []any:
		for _, e := range x {
			if !redactIdentity(e) {
				return false
			}
		}
	case map[string]any:
		for k, e := range x {
			if redact.Redact(k) != k || !redactIdentity(e) {
				return false
			}
		}
	}
	return true
}

// cfgDir is the v4 configuration directory.
func cfgDir() string { return platform.EtcDir() }

// Configuration commands use fixed executables and arguments without a shell.
func cfgCommand(name string, args ...string) ([]byte, bool) {
	out, _, code, err := platform.ExecRunner{}.Run(context.Background(), name, args, nil)
	return out, err == nil && code == 0
}

func cfgUCI(key string) (string, bool) {
	out, ok := cfgCommand("uci", "-q", "get", key)
	return strings.TrimSpace(string(out)), ok
}

// withCfgLock prepares the directory, takes .cfg.lock and runs fn.
func withCfgLock(fn func(dir string) map[string]any) map[string]any {
	dir := cfgDir()
	if err := platform.EnsurePrivateDir(dir); err != nil {
		return cfgErr(codeInternal)
	}
	release, err := intent.Lock(dir)
	switch {
	case errors.Is(err, platform.ErrPair):
		return cfgErr("E_RECOVERY_REQUIRED")
	case errors.Is(err, platform.ErrLocked):
		return cfgErr(codeBusy)
	case err != nil:
		return cfgErr(codeInternal)
	}
	defer release()
	return fn(dir)
}

// loadVault maps store errors to RPC codes ("" on success).
func loadVault(dir string) (*vault.Store, string) {
	s, err := vault.Load(dir)
	switch {
	case errors.Is(err, vault.ErrSchemaUnsupported):
		return nil, codeSchemaUnsupported
	case err != nil:
		return nil, codeInternal
	}
	return s, ""
}

// cfgView is the shared read view (intent_get, `homenet intent show`).
type cfgView struct {
	Code    string
	Loaded  intent.Loaded
	Secrets []vault.Meta
}

// readCfgView loads both files without writing anything.
func readCfgView() (v cfgView) {
	dir := cfgDir()
	stable, err := intent.ReadFence(dir)
	if errors.Is(err, platform.ErrLocked) {
		return cfgView{Code: codeBusy}
	}
	if err != nil {
		return cfgView{Code: "E_RECOVERY_REQUIRED"}
	}
	defer func() {
		if !stable() {
			v = cfgView{Code: codeBusy}
		}
	}()
	st, code := loadVault(dir)
	if code != "" {
		return cfgView{Code: code}
	}
	l, err := intent.Load(dir, st)
	switch {
	case errors.Is(err, intent.ErrSchemaUnsupported):
		return cfgView{Code: codeSchemaUnsupported}
	case errors.Is(err, intent.ErrCorrupt):
		l = intent.Loaded{Present: true, SHA256: l.SHA256, Errors: vault.ValidationErrors{{Path: "intent", Code: vault.CodeType}}}
	case err != nil:
		return cfgView{Code: codeInternal}
	}
	uses := l.Uses
	if !l.Valid && l.Present {
		uses, _ = intent.ScanRefs(dir)
	}
	return cfgView{Loaded: l, Secrets: st.MetaList(intent.InUse(uses))}
}

// intentBody renders the intent part of a read view.
func intentBody(l intent.Loaded) map[string]any {
	prefix := any(nil)
	if l.SHA256 != "" {
		prefix = l.SHA256[:12]
	}
	var doc any
	if l.Doc != nil {
		doc = l.Doc
	}
	return map[string]any{
		"present": l.Present, "valid": l.Valid, "revision": l.Revision, "sha256_prefix": prefix,
		"intent": doc, "errors": capErrors(l.Errors),
	}
}
