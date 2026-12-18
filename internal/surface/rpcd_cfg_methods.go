package surface

import (
	"encoding/json"
	"errors"
	"strconv"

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

func (tx *cfgTx) putSecret(ref string, cred vault.Cred) map[string]any {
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

func runSecretSet(p map[string]any) map[string]any {
	cred, e := parseSecret(p)
	if e != nil {
		return e
	}
	ref := p["ref"].(string)
	return withVault(func(tx *cfgTx) map[string]any {
		if e := tx.putSecret(ref, cred); e != nil {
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
