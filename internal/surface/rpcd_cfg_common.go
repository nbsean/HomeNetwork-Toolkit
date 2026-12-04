package surface

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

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
	kindBool  // T-C V2-5: task_start_vps_deploy auto_import
)

type paramSpec struct {
	kind     paramKind
	required bool
}

type cfgMethod struct {
	params map[string]paramSpec
	write  bool
	run    func(p map[string]any) map[string]any
}

// cfgMethods is the fixed v4 method table.
var cfgMethods = map[string]cfgMethod{
	"intent_get":  {params: map[string]paramSpec{}, run: runIntentGet},
	"secret_list": {params: map[string]paramSpec{}, run: runSecretList},
	"intent_set": {write: true, run: runIntentSet, params: map[string]paramSpec{
		"base_revision": {kindInt, true}, "intent": {kindObject, true}}},
	"secret_set": {write: true, run: runSecretSet, params: map[string]paramSpec{
		"ref": {kindString, true}, "type": {kindString, true}, "value": {kindString, false}, "fields": {kindObject, false}}},
	"secret_delete": {write: true, run: runSecretDelete, params: map[string]paramSpec{"ref": {kindString, true}}},
}

// cfgSignatures is the `list` entry of the v4 methods (rpcd blobmsg types:
// "string" -> string, 0 -> int32, {} -> table).
func cfgSignatures() map[string]any {
	return map[string]any{
		"intent_get": map[string]any{}, "secret_list": map[string]any{},
		"intent_set":    map[string]any{"base_revision": 0, "intent": map[string]any{}},
		"secret_set":    map[string]any{"ref": "string", "type": "string", "value": "string", "fields": map[string]any{}},
		"secret_delete": map[string]any{"ref": "string"},
	}
}

func isCfgMethod(m string) bool {
	_, ok := lookupCfg(m)
	return ok
}

// lookupCfg finds a method in the configuration table or in the v4 report
// table (T-C V2-2); both run through callCfg.
func lookupCfg(m string) (cfgMethod, bool) {
	if spec, ok := cfgMethods[m]; ok {
		return spec, true
	}
	if spec, ok := cfgReportMethods[m]; ok {
		return spec, true
	}
	if spec, ok := cfgNezhaMethods[m]; ok { // T-C V2-4
		return spec, true
	}
	spec, ok := cfgInboundMethods[m] // T-C V2-3
	return spec, ok
}

// callCfg is the single entry of every v4 method (exit 0 on every result).
func callCfg(method string) int {
	spec, _ := lookupCfg(method)
	p, ok := readCfgParams(os.Stdin, spec.params)
	if !ok {
		return emitCfg(method, cfgErr(codeInvalidParam))
	}
	return emitCfg(method, spec.run(p))
}

// readCfgParams decodes the bounded stdin, strips the string session key
// and applies the typed whitelist. Any violation is a single false result
// (the caller reports E_INVALID_PARAM without echoing anything).
func readCfgParams(r io.Reader, spec map[string]paramSpec) (map[string]any, bool) {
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
	if s, has := m[rpcSessionKey]; has {
		if _, isStr := s.(string); !isStr {
			return nil, false
		}
		delete(m, rpcSessionKey)
	}
	for k, v := range m {
		ps, known := spec[k]
		if !known || !kindOK(ps.kind, v) {
			return nil, false
		}
	}
	for k, ps := range spec {
		if _, has := m[k]; ps.required && !has {
			return nil, false
		}
	}
	return m, true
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
func cfgErr(code string, errs ...vault.FieldError) map[string]any {
	out := map[string]any{"ok": false, "code": code, "error": code}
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
	addEnvelope(body, cfgEnvelope(method, body)) // §20: additive
	out, ok := guardMethod(method, body)
	if !ok {
		out = map[string]any{"ok": false, "code": codeInternal, "error": codeInternal, "method": method}
		addEnvelope(out, envelopeErr(codeInternal, "", ""))
	}
	writeJSON(out)
	return 0
}

// cfgEnvelope builds the §20 envelope of a v4 method reply from the reply
// itself, so the envelope can never disagree with the legacy fields.
func cfgEnvelope(method string, body map[string]any) map[string]any {
	if body["ok"] == false {
		code, _ := body["error"].(string)
		if code == "" {
			code, _ = body["code"].(string)
		}
		path := ""
		if errs, ok := body["errors"].([]vault.FieldError); ok && len(errs) > 0 {
			path = errs[0].Path
		}
		detail, _ := body["detail"].(string)
		if detail == "" { // render_report carries the cause in `reason`
			detail, _ = body["reason"].(string)
		}
		return envelopeErr(code, detail, path)
	}
	data := map[string]any{}
	switch method {
	case "intent_get":
		if rev, has := body["revision"]; has {
			data["revision"] = rev
		}
	case "audit_v4":
		if v, has := body["mode"]; has {
			data["mode"] = v
		}
		if v, has := body["pass"]; has {
			data["pass"] = v
		}
	case "render_report":
		if v, has := body["generation_id"]; has {
			data["generation_id"] = v
		}
		if v, has := body["can_apply"]; has {
			data["can_apply"] = v
		}
	}
	return envelopeOK(outcomeCode(method), data)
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
	if err != nil || !isObj || !redactIdentity(m) {
		return nil, false
	}
	return m, true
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

// withCfgLock prepares the directory, takes .cfg.lock and runs fn.
func withCfgLock(fn func(dir string) map[string]any) map[string]any {
	dir := cfgDir()
	if err := platform.EnsurePrivateDir(dir); err != nil {
		return cfgErr(codeInternal)
	}
	release, err := intent.Lock(dir)
	switch {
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
func readCfgView() cfgView {
	dir := cfgDir()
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

func nowStamp() string { return time.Now().UTC().Format("2006-01-02T15:04:05Z") }
