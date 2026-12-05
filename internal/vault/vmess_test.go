// SPDX-License-Identifier: GPL-3.0-or-later

package vault

import (
	"strings"
	"testing"
)

// vmUUID is a synthetic uuid built at run time (no literal in the source).
func vmUUID() string {
	return strings.Join([]string{"0a1b2c3d", "4e5f", "4a6b", "8c7d", "9e0f1a2b3c4d"}, "-")
}

// v1.6.0 PR V: vmess self-hosted nodes (closed field set, AEAD only).

func vmessFields() map[string]string {
	return map[string]string{"protocol": "vmess", "server": "203.0.113.40", "port": "8080",
		"uuid": vmUUID(), "network": "http", "path": "/v"}
}

func TestVmessNodeValid(t *testing.T) {
	for _, mut := range []func(map[string]string){
		func(map[string]string) {},
		func(f map[string]string) { f["network"] = "tcp"; delete(f, "path") },
		func(f map[string]string) { f["network"] = "ws"; f["host"] = "edge.example.net" },
		func(f map[string]string) { f["tls"] = "true"; f["sni"] = "edge.example.net" },
		func(f map[string]string) { f["cipher"] = "chacha20-poly1305" },
	} {
		f := vmessFields()
		mut(f)
		if errs := checkFields(TypeNode, f); len(errs) != 0 {
			t.Fatalf("%v refused: %v", f, errs)
		}
	}
}

func TestVmessNodeRefused(t *testing.T) {
	cases := []struct {
		path, code string
		mut        func(map[string]string)
	}{
		{"fields.network", CodeEnum, func(f map[string]string) { f["network"] = "grpc" }},
		{"fields.path", CodePattern, func(f map[string]string) { f["path"] = "v/../x" }},
		{"fields.path", CodeRequired, func(f map[string]string) { delete(f, "path") }},
		{"fields.path", CodeConflict, func(f map[string]string) { f["network"] = "tcp" }},
		{"fields.sni", CodeConflict, func(f map[string]string) { f["sni"] = "edge.example.net" }},
		{"fields.tls", CodePattern, func(f map[string]string) { f["tls"] = "yes" }},
		{"fields.cipher", CodeEnum, func(f map[string]string) { f["cipher"] = "rc4" }},
		{"fields.alter_id", CodeUnknownKey, func(f map[string]string) { f["alter_id"] = "64" }},
		{"fields.skip_cert_verify", CodeUnknownKey, func(f map[string]string) { f["skip_cert_verify"] = "true" }},
		{"fields.uuid", CodePattern, func(f map[string]string) { f["uuid"] = "not-a-uuid" }},
	}
	for _, c := range cases {
		f := vmessFields()
		c.mut(f)
		errs := checkFields(TypeNode, f)
		found := false
		for _, e := range errs {
			found = found || (e.Path == c.path && e.Code == c.code)
		}
		if !found {
			t.Fatalf("%s/%s: got %v", c.path, c.code, errs)
		}
	}
}
