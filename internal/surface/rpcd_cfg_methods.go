package surface

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// The v4 configuration methods. Read methods (intent_get, secret_list)
// only read; write methods run under .cfg.lock. No response ever carries a
// credential value: only redacted metadata (vault.Meta).

// The CLI and rpcd expose the same document and secret metadata. Only
// rpcd adds the capability negotiation data and recovery notice.
func readIntentBody() map[string]any {
	v := readCfgView()
	if v.Code != "" {
		return cfgErr(v.Code)
	}
	out := intentBody(v.Loaded)
	out["secrets_meta"] = v.Secrets
	return out
}

func runIntentGet(_ map[string]any) map[string]any {
	out := readIntentBody()
	if out["ok"] == false {
		return out
	}
	if n := intent.RecoveryNotice(); n != "" {
		out["config_recovery"] = n
	}
	out["enums"] = intent.Enums()
	addContract(out, intentCapabilities()) // rpcd_ro_contract.go: contract 2, contract_max, capabilities
	return out
}

func runSecretList(_ map[string]any) map[string]any {
	v := readCfgView()
	if v.Code != "" {
		return cfgErr(v.Code)
	}
	return map[string]any{"secrets": v.Secrets}
}

// cfgTx is the locked write context: the loaded vault and the references
// the stored intent makes (scanned without the vault cross-check).
type cfgTx struct {
	dir   string
	st    *vault.Store
	inUse map[string][]string
}

// withVault runs fn under .cfg.lock with the vault and reference map loaded.
func withVault(fn func(tx *cfgTx) map[string]any) map[string]any {
	return withCfgLock(func(dir string) map[string]any {
		st, code := loadVault(dir)
		if code != "" {
			return cfgErr(code)
		}
		uses, err := intent.ScanRefs(dir)
		if err != nil {
			return cfgErr(codeInternal)
		}
		return fn(&cfgTx{dir: dir, st: st, inUse: intent.InUse(uses)})
	})
}

// save writes the vault, mapping an oversize store to E_VALIDATION.
func (tx *cfgTx) save() map[string]any {
	return saveError(vault.Save(tx.dir, tx.st))
}

func saveError(err error) map[string]any {
	var ve vault.ValidationErrors
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ve):
		return cfgValidation(ve)
	}
	return cfgErr(codeInternal)
}

func runIntentSet(p map[string]any) map[string]any {
	base, _ := strconv.Atoi(p["base_revision"].(json.Number).String())
	return withVault(func(tx *cfgTx) map[string]any {
		cur, err := intent.Load(tx.dir, tx.st)
		switch {
		case errors.Is(err, intent.ErrSchemaUnsupported):
			return cfgErr(codeSchemaUnsupported)
		case err != nil && !errors.Is(err, intent.ErrCorrupt):
			return cfgErr(codeInternal)
		case base != cur.Revision:
			return cfgErr(codeConflict)
		}
		res := intent.Validate(p["intent"], tx.st)
		switch {
		case res.SchemaNew:
			return cfgErr(codeSchemaUnsupported)
		case len(res.Errors) > 0:
			return cfgValidation(res.Errors)
		}
		// Conflict detection and validation above are mandatory even for a no-op.
		if cur.Present && cur.Valid && intent.Unchanged(tx.dir, res.Doc, cur.Revision) {
			return map[string]any{"revision": cur.Revision}
		}
		rev := cur.Revision + 1
		switch err := intent.Save(tx.dir, res.Doc, rev); {
		case errors.Is(err, intent.ErrTooLarge):
			return cfgFieldError("intent", vault.CodeRange)
		case err != nil:
			return cfgErr(codeInternal)
		}
		return map[string]any{"revision": rev}
	})
}

// secretInput extracts value / fields; fields must map to strings only.
func secretInput(p map[string]any) (*string, map[string]string, bool) {
	var value *string
	if s, ok := p["value"].(string); ok {
		value = &s
	}
	raw, has := p["fields"].(map[string]any)
	if !has {
		return value, nil, true
	}
	fields := map[string]string{}
	for k, v := range raw {
		s, ok := v.(string)
		if !ok {
			return nil, nil, false
		}
		fields[k] = s
	}
	return value, fields, true
}

func refErr(ref string) map[string]any {
	if vault.RefRE.MatchString(ref) {
		return nil
	}
	return cfgFieldError("ref", vault.CodePattern)
}

func parseSecret(p map[string]any) (vault.Cred, map[string]any) {
	ref := p["ref"].(string)
	if e := refErr(ref); e != nil {
		return vault.Cred{}, e
	}
	value, fields, ok := secretInput(p)
	if !ok {
		return vault.Cred{}, cfgFieldError("fields", vault.CodeType)
	}
	cred, errs := vault.Validate(p["type"].(string), value, fields)
	if len(errs) > 0 {
		return vault.Cred{}, cfgValidation(errs)
	}
	return cred, nil
}

func (tx *cfgTx) putSecret(ref string, cred vault.Cred, guarded bool) map[string]any {
	// An older tab must not replace a saved subscription via the legacy
	// URL writer (including a batch). Other kinds of URL stay editable.
	if prev, ok := tx.st.Cred(ref); !guarded && cred.Type == vault.TypeURL && (!ok || prev.Value != cred.Value) {
		for _, path := range tx.inUse[ref] {
			if strings.HasSuffix(path, ".subscription_ref") {
				return cfgErr(codeConflict)
			}
		}
	}
	old, exists := tx.st.TypeOf(ref)
	switch {
	case exists && old == vault.TypeInboundCred:
		return cfgFieldError("ref", vault.CodeConflict)
	case exists && old != cred.Type && len(tx.inUse[ref]) > 0:
		return inUseErr(tx.inUse[ref])
	}
	if err := tx.st.PutIfChanged(ref, cred, nowUTC()); err != nil {
		return cfgErr(codeInternal)
	}
	return nil
}

// The subscription dialogs use fields as a compare-and-set guard on URL
// writes. A pre-guard backend rejects value + fields instead of ignoring
// the condition. Neither the guard nor the URL is echoed or stored as metadata.
func (tx *cfgTx) subscriptionGuard(ref string, g map[string]any) map[string]any {
	add, creating := g["add"].(string)
	id, editing := g["replace"].(string)
	match, hasMatch := g["match"].(string)
	base, ok := g["base"].(string)
	if creating {
		id = add
	}
	if !ok || !intent.ValidID(id) || creating == editing || (creating && len(g) != 2) || (editing && (!hasMatch || len(g) != 3)) {
		return cfgFieldError("fields", vault.CodeType)
	}
	cur, err := intent.Load(tx.dir, nil)
	if err != nil || !cur.Valid || base != strconv.Itoa(cur.Revision) {
		return cfgErr(codeConflict)
	}
	meta, exists := tx.st.MetaOf(ref, nil)
	if creating && (exists || len(tx.inUse[ref]) != 0) || editing && (match != meta.Fingerprint || exists && meta.Type != vault.TypeURL) {
		return cfgErr(codeConflict)
	}
	// A draft-only addition can also be edited. Never replace a credential
	// bound to another stored subscription, even if its fingerprint matches.
	rows, _ := cur.Doc["airports"].([]any)
	for _, row := range rows {
		a := row.(map[string]any)
		sameID, sameRef := a["id"] == id, a["subscription_ref"] == ref
		if sameID != sameRef || creating && sameID {
			return cfgErr(codeConflict)
		}
	}
	return nil
}

// Keep parsing outside the write lock on the single-item path. A
// rejected input must not create the configuration directory.
func guardedSecret(p map[string]any) (vault.Cred, map[string]any, map[string]any) {
	var guard map[string]any
	if p["type"] == vault.TypeURL {
		if guard, _ = p["fields"].(map[string]any); guard != nil {
			p = map[string]any{"ref": p["ref"], "type": p["type"], "value": p["value"]}
		}
	}
	cred, err := parseSecret(p)
	return cred, guard, err
}

func (tx *cfgTx) setSecret(ref string, cred vault.Cred, guard map[string]any) map[string]any {
	if guard != nil {
		if e := tx.subscriptionGuard(ref, guard); e != nil {
			return e
		}
	}
	return tx.putSecret(ref, cred, guard != nil)
}

func runSecretSet(p map[string]any) map[string]any {
	cred, guard, err := guardedSecret(p)
	if err != nil {
		return err
	}
	ref := p["ref"].(string)
	return withVault(func(tx *cfgTx) map[string]any {
		if e := tx.setSecret(ref, cred, guard); e != nil {
			return e
		}
		if e := tx.save(); e != nil {
			return e
		}
		meta, _ := tx.st.MetaOf(ref, tx.inUse[ref])
		return map[string]any{"secret": meta}
	})
}

func inUseErr(paths []string) map[string]any {
	out := cfgErr(codeInUse)
	out["in_use_by"] = paths
	return out
}

func runSecretDelete(p map[string]any) map[string]any {
	ref := p["ref"].(string)
	if e := refErr(ref); e != nil {
		return e
	}
	return withVault(func(tx *cfgTx) map[string]any {
		if _, ok := tx.st.TypeOf(ref); !ok {
			return cfgErr(codeNotFound)
		}
		if paths := tx.inUse[ref]; len(paths) > 0 {
			return inUseErr(paths)
		}
		_ = tx.st.Delete(ref)
		if e := tx.save(); e != nil {
			return e
		}
		return map[string]any{"deleted": ref}
	})
}
