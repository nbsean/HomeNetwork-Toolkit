package surface

import (
	"encoding/json"
	"errors"
	"strconv"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// The 5 v4 configuration methods. Read methods (intent_get, secret_list)
// only read; write methods run under .cfg.lock. No response ever carries a
// credential value: only redacted metadata (vault.Meta).

func runIntentGet(_ map[string]any) map[string]any {
	v := readCfgView()
	if v.Code != "" {
		return cfgErr(v.Code)
	}
	out := intentBody(v.Loaded)
	out["enums"] = intent.Enums()
	out["secrets_meta"] = v.Secrets
	out["capabilities"] = intent.Capabilities()
	return out
}

func runSecretList(_ map[string]any) map[string]any {
	v := readCfgView()
	if v.Code != "" {
		return cfgErr(v.Code)
	}
	return map[string]any{"secrets": v.Secrets}
}

func runIntentSet(p map[string]any) map[string]any {
	base, _ := strconv.Atoi(p["base_revision"].(json.Number).String())
	doc := p["intent"]
	return withCfgLock(func(dir string) map[string]any {
		st, code := loadVault(dir)
		if code != "" {
			return cfgErr(code)
		}
		cur, err := intent.Load(dir, st)
		switch {
		case errors.Is(err, intent.ErrSchemaUnsupported):
			return cfgErr(codeSchemaUnsupported)
		case err != nil && !errors.Is(err, intent.ErrCorrupt):
			return cfgErr(codeInternal)
		}
		if base != cur.Revision {
			return cfgErr(codeConflict)
		}
		res := intent.Validate(doc, st)
		if res.SchemaNew {
			return cfgErr(codeSchemaUnsupported)
		}
		if len(res.Errors) > 0 {
			return cfgValidation(res.Errors)
		}
		rev := cur.Revision + 1
		switch err := intent.Save(dir, res.Doc, rev); {
		case errors.Is(err, intent.ErrTooLarge):
			return cfgValidation(vault.ValidationErrors{{Path: "intent", Code: vault.CodeRange}})
		case err != nil:
			return cfgErr(codeInternal)
		}
		return map[string]any{"revision": rev}
	})
}

// secretInput extracts value / fields; fields must map to strings only.
func secretInput(p map[string]any) (*string, map[string]string, vault.ValidationErrors) {
	var value *string
	if s, ok := p["value"].(string); ok {
		value = &s
	}
	raw, has := p["fields"].(map[string]any)
	if !has {
		return value, nil, nil
	}
	fields := map[string]string{}
	for k, v := range raw {
		s, ok := v.(string)
		if !ok {
			return nil, nil, vault.ValidationErrors{{Path: "fields", Code: vault.CodeType}}
		}
		fields[k] = s
	}
	return value, fields, nil
}

func runSecretSet(p map[string]any) map[string]any {
	ref := p["ref"].(string)
	if !vault.RefRE.MatchString(ref) {
		return cfgValidation(vault.ValidationErrors{{Path: "ref", Code: vault.CodePattern}})
	}
	value, fields, errs := secretInput(p)
	if len(errs) > 0 {
		return cfgValidation(errs)
	}
	cred, errs := vault.Validate(p["type"].(string), value, fields)
	if len(errs) > 0 {
		return cfgValidation(errs)
	}
	return withCfgLock(func(dir string) map[string]any {
		st, code := loadVault(dir)
		if code != "" {
			return cfgErr(code)
		}
		if old, ok := st.TypeOf(ref); ok && old == vault.TypeInboundCred {
			return cfgValidation(vault.ValidationErrors{{Path: "ref", Code: vault.CodeConflict}})
		}
		uses, err := intent.ScanRefs(dir)
		if err != nil {
			return cfgErr(codeInternal)
		}
		inUse := intent.InUse(uses)[ref]
		if old, ok := st.TypeOf(ref); ok && old != cred.Type && len(inUse) > 0 {
			return inUseErr(inUse)
		}
		if err := st.Put(ref, cred, nowStamp()); err != nil {
			return cfgErr(codeInternal)
		}
		if err := vault.Save(dir, st); err != nil {
			var ve vault.ValidationErrors
			if errors.As(err, &ve) {
				return cfgValidation(ve)
			}
			return cfgErr(codeInternal)
		}
		meta, _ := st.MetaOf(ref, inUse)
		return map[string]any{"secret": meta}
	})
}

func inUseErr(paths []string) map[string]any {
	out := cfgErr(codeInUse)
	out["in_use_by"] = sortedStrings(paths)
	return out
}

func runSecretDelete(p map[string]any) map[string]any {
	ref := p["ref"].(string)
	if !vault.RefRE.MatchString(ref) {
		return cfgValidation(vault.ValidationErrors{{Path: "ref", Code: vault.CodePattern}})
	}
	return withCfgLock(func(dir string) map[string]any {
		st, code := loadVault(dir)
		if code != "" {
			return cfgErr(code)
		}
		if _, ok := st.TypeOf(ref); !ok {
			return cfgErr(codeNotFound)
		}
		uses, err := intent.ScanRefs(dir)
		if err != nil {
			return cfgErr(codeInternal)
		}
		if paths := intent.InUse(uses)[ref]; len(paths) > 0 {
			return inUseErr(paths)
		}
		_ = st.Delete(ref)
		if err := vault.Save(dir, st); err != nil {
			return cfgErr(codeInternal)
		}
		return map[string]any{"deleted": ref}
	})
}
