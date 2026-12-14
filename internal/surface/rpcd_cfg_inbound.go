package surface

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/inbound"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// inbound_rotate / inbound_export (admin group; this file must not import
// txn or task). rotate holds .cfg.lock, writes the vault and the private
// client file; export writes nothing and spawns nothing. Both responses
// go through guardOutput with exactly one exempt JSON path each
// (exemptPaths in rpcd_cfg_common.go), which still refuses any PEM private
// key marker and any server private key byte.

var cfgInboundMethods = map[string]cfgMethod{
	"dns_reconnect":   {write: true, run: runDNSReconnect, params: map[string]paramSpec{"group": {kindString, true}, "confirm": {kindBool, true}}},
	"network_review":  {run: runNetworkReview, params: map[string]paramSpec{"dns_probe": {kindBool, false}, "query": {kindString, true}, "draft": {kindObject, false}}},
	"access_manage":   {write: true, run: runAccessManage, params: map[string]paramSpec{"request": {kindObject, true}}},
	"access_grant":    {write: true, run: runAccessGrant, params: map[string]paramSpec{"pins": {kindObject, false}, "label": {kindString, false}, "device": {kindString, true}, "peer": {kindString, true}, "revision": {kindString, true}, "lan": {kindArray, true}}},
	"inbound_network": {run: runInboundNetwork, params: map[string]paramSpec{"listener_id": {kindString, false}}},
	"inbound_rotate": {write: true, run: runInboundRotate, params: map[string]paramSpec{
		"ref": {kindString, true}, "protocol": {kindString, true}, "ss_cipher": {kindString, false}}},
	"inbound_export": {run: runInboundExport, params: map[string]paramSpec{
		"listener_id": {kindString, true}, "endpoint_override": {kindObject, false}}},
}

func inboundSignatures() map[string]any {
	return map[string]any{
		"dns_reconnect":   map[string]any{"group": "string", "confirm": true},
		"network_review":  map[string]any{"dns_probe": true, "query": "string", "draft": map[string]any{}},
		"access_manage":   map[string]any{"request": map[string]any{}},
		"access_grant":    map[string]any{"pins": map[string]any{}, "label": "string", "device": "string", "peer": "string", "revision": "string", "lan": []any{}},
		"inbound_network": map[string]any{"listener_id": "string"},
		"inbound_rotate":  map[string]any{"ref": "string", "protocol": "string", "ss_cipher": "string"},
		"inbound_export":  map[string]any{"listener_id": "string", "endpoint_override": map[string]any{}},
	}
}

const exportDirName = "export"

// clientPath is $HOMENET_ETC/export/inbound-<ref>.client.json.
func clientPath(dir, ref string) string {
	return filepath.Join(dir, exportDirName, "inbound-"+ref+".client.json")
}

func rotationFields(p map[string]any) (map[string]string, map[string]any) {
	ref, proto := p["ref"].(string), p["protocol"].(string)
	cipher, _ := p["ss_cipher"].(string)
	if e := refErr(ref); e != nil {
		return nil, e
	}
	if spec, ok := intent.Protocol(proto); !ok || !spec.Inbound() {
		return nil, cfgValidation(vault.ValidationErrors{{Path: "protocol", Code: vault.CodeEnum}})
	}
	fields, err := inbound.Generate(proto, cipher)
	if err != nil {
		return nil, cfgValidation(vault.ValidationErrors{{Path: "ss_cipher", Code: vault.CodeEnum}})
	}
	return fields, nil
}

func runInboundRotate(p map[string]any) map[string]any {
	ref := p["ref"].(string)
	fields, e := rotationFields(p)
	if e != nil {
		return e
	}
	return withVault(func(tx *cfgTx) map[string]any { return rotateLocked(tx, ref, fields) })
}

func rotateLocked(tx *cfgTx, ref string, fields map[string]string) map[string]any {
	if old, ok := tx.st.TypeOf(ref); ok && old != vault.TypeInboundCred {
		return cfgValidation(vault.ValidationErrors{{Path: "ref", Code: vault.CodeConflict}})
	}
	client, err := inbound.RotateClient(ref, fields)
	if err != nil {
		return cfgErr(codeInternal)
	}
	b, err := json.MarshalIndent(client, "", "  ")
	if err != nil {
		return cfgErr(codeInternal)
	}
	path := clientPath(tx.dir, ref)
	if err := platform.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return cfgErr(codeInternal)
	}
	if _, err := platform.RegularFileExists(path); err != nil {
		return cfgErr(codeInternal)
	}
	if err := tx.st.Put(ref, vault.Cred{Type: vault.TypeInboundCred, Fields: fields}, nowStamp()); err != nil {
		return cfgErr(codeInternal)
	}
	if e := tx.savePair(path, append(b, '\n')); e != nil {
		return e
	}
	return map[string]any{"one_time_client": client, "export_path": path, exemptSecretsKey: []string{fields["private_key"]}}
}

// exportParams validates endpoint_override {host?, port?}.
func exportParams(p map[string]any) (string, int, bool) {
	o, has := p["endpoint_override"].(map[string]any)
	if !has {
		return "", 0, true
	}
	host, port := "", 0
	for k, v := range o {
		switch k {
		case "host":
			s, ok := v.(string)
			if !ok || s == "" {
				return "", 0, false
			}
			host = s
		case "port":
			n, ok := v.(json.Number)
			i, err := strconv.Atoi(n.String())
			if !ok || err != nil || i < 1 || i > 65535 {
				return "", 0, false
			}
			port = i
		default:
			return "", 0, false
		}
	}
	return host, port, true
}

func runInboundExport(p map[string]any) map[string]any {
	host, port, ok := exportParams(p)
	if !ok {
		return cfgValidation(vault.ValidationErrors{{Path: "endpoint_override", Code: vault.CodePattern}})
	}
	b, secrets, code := exportBundle(p["listener_id"].(string), host, port)
	if code != "" {
		return cfgErr(code)
	}
	return map[string]any{"export_bundle": b, exemptSecretsKey: secrets}
}

// exportBundle is the shared read path of inbound_export and the CLI.
func exportBundle(id, host string, port int) (inbound.Bundle, []string, string) {
	v := readCfgView()
	switch {
	case v.Code != "":
		return inbound.Bundle{}, nil, v.Code
	case !v.Loaded.Valid || v.Loaded.Doc == nil:
		return inbound.Bundle{}, nil, codeValidation
	}
	st, code := loadVault(cfgDir())
	if code != "" {
		return inbound.Bundle{}, nil, code
	}
	for _, l := range inbound.Listeners(v.Loaded.Doc) {
		if l.ID != id {
			continue
		}
		t, err := inbound.ResolveTarget(l, st, host, port)
		if err != nil {
			return inbound.Bundle{}, nil, codeValidation
		}
		b, err := inbound.Export(l, st, t)
		if err != nil {
			return inbound.Bundle{}, nil, codeValidation
		}
		return b, inbound.ServerSecrets(l, st), ""
	}
	return inbound.Bundle{}, nil, codeNotFound
}

// stringsOf flattens a decoded JSON value to its strings (keys included).
func stringsOf(v any, out *strings.Builder) {
	switch x := v.(type) {
	case string:
		out.WriteString(x + "\n")
	case []any:
		for _, e := range x {
			stringsOf(e, out)
		}
	case map[string]any:
		for k, e := range x {
			out.WriteString(k + "\n")
			stringsOf(e, out)
		}
	}
}
