package surface

import (
	"errors"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// secret_batch has the same admin ACL and input ceiling as secret_set.
// Nested operations are data only: no method dispatch, sessions or deletes.
// The locked vault is private to this request until the single commit.
func runSecretBatch(p map[string]any) map[string]any {
	items := p["items"].([]any)
	rotate, _ := p["rotate"].(map[string]any)
	initial, _ := p["initial"].(map[string]any)
	if len(items) == 0 || len(items) > 64 || (rotate != nil && initial != nil) {
		return cfgErr(codeInvalidParam)
	}
	if rotate != nil && !validParams(rotate, cfgInboundMethods["inbound_rotate"].params) {
		return cfgErr(codeInvalidParam)
	}
	return withVault(func(tx *cfgTx) map[string]any {
		seen := map[string]bool{}
		for _, item := range items {
			row, ok := item.(map[string]any)
			if !ok || !validParams(row, secretParams) {
				return cfgErr(codeInvalidParam)
			}
			ref := row["ref"].(string)
			if seen[ref] {
				return cfgErr(codeInvalidParam)
			}
			seen[ref] = true
			cred, e := parseSecret(row)
			if e != nil {
				return e
			}
			if e := tx.putSecret(ref, cred); e != nil {
				return e
			}
		}
		out := map[string]any{}
		switch {
		case initial != nil:
			// First-run only. A concurrent initialization must never be overwritten.
			present, err := platform.RegularFileExists(intent.Path(tx.dir))
			if err != nil {
				return cfgErr(codeInternal)
			}
			if present {
				return cfgErr(codeConflict)
			}
			res := intent.Validate(initial, tx.st)
			if res.SchemaNew {
				return cfgErr(codeSchemaUnsupported)
			}
			if len(res.Errors) > 0 {
				return cfgValidation(res.Errors)
			}
			data, err := intent.Encode(res.Doc, 1)
			if errors.Is(err, intent.ErrTooLarge) {
				return cfgValidation(vault.ValidationErrors{{Path: "intent", Code: vault.CodeRange}})
			}
			if err != nil {
				return cfgErr(codeInternal)
			}
			if e := tx.savePair(intent.Path(tx.dir), data); e != nil {
				return e
			}
			out["revision"] = 1
		case rotate != nil:
			ref := rotate["ref"].(string)
			if seen[ref] {
				return cfgErr(codeInvalidParam)
			}
			fields, e := rotationFields(rotate)
			if e != nil {
				return e
			}
			result := rotateLocked(tx, ref, fields)
			if result["ok"] == false {
				return result
			}
			// Never expose the one-time client or any private material in this RPC.
		default:
			if e := tx.save(); e != nil {
				return e
			}
		}
		return out
	})
}

func (tx *cfgTx) savePair(path string, data []byte) map[string]any {
	b, err := tx.st.Encode()
	if err == nil {
		err = platform.WritePrivatePair(vault.Path(tx.dir), b, path, data)
	}
	return saveError(err)
}
