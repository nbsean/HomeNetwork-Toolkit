// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"encoding/json"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Contract 3 (v2.0.0): every rpcd reply that carries "ok" carries the
// mandatory "envelope" with ASCII machine codes, derived from the finished
// body inside writeJSON so it can never disagree with it. Shape
// (contracts/envelope.schema.json):
//
//	{"v":1,"ok":bool,"code":"ok"|"E_*","detail_code"?,"path"?}
//
// detail_code / path appear only on failures. Bodies carry no free-text
// error, detail or reason fields; every state value is an ASCII code.
const envelopeVersion = 1

func envelopeOf(body map[string]any) map[string]any {
	b, err := json.Marshal(body)
	if err != nil {
		return nil
	}
	var d map[string]any // decoded copy: []vault.FieldError and []any look alike
	if json.Unmarshal(b, &d) != nil {
		return nil
	}
	ok, _ := d["ok"].(bool)
	env := map[string]any{"v": envelopeVersion, "ok": ok, "code": "ok"}
	if ok {
		return env
	}
	code, _ := d["code"].(string)
	env["code"] = code
	dc, _ := d["detail_code"].(string)
	if errs, _ := d["errors"].([]any); len(errs) > 0 {
		if e0, _ := errs[0].(map[string]any); e0 != nil {
			if p, _ := e0["path"].(string); p != "" {
				env["path"] = p
			}
			if c, _ := e0["code"].(string); dc == "" && vaultFieldCode(c) {
				dc = c
			}
		}
	}
	if dc != "" {
		env["detail_code"] = dc
	}
	return env
}

// vaultFieldCode accepts exactly the closed vault field-error code set
// (contracts/envelope.schema.json $defs/detail_code lists the same codes).
func vaultFieldCode(s string) bool {
	switch s {
	case vault.CodeConflict, vault.CodeCount, vault.CodeDuplicate, vault.CodeEnum, vault.CodePattern, vault.CodeRange,
		vault.CodeRefMissing, vault.CodeRefType, vault.CodeRequired, vault.CodeSensitive, vault.CodeType, vault.CodeUnknownKey:
		return true
	}
	return false
}

// addEnvelope sets body["envelope"] for every reply that carries "ok".
func addEnvelope(v map[string]any) {
	if _, has := v["ok"]; !has {
		return
	}
	if e := envelopeOf(v); e != nil {
		v["envelope"] = e
	}
}
