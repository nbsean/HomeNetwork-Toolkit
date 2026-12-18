// SPDX-License-Identifier: GPL-3.0-or-later
package vault

import (
	"strings"
	"testing"
)

func TestFieldRuleContract(t *testing.T) {
	// Keep the public error order and the distinction between required,
	// optional and forbidden fields independent of the implementation.
	want := map[string]string{
		"vless-reality": "fingerprint flow mlkem port! protocol! public_key! server! short_id sni uuid!",
		"anytls":        "ca_sha256 fingerprint password! port! protocol! server! sni",
		"hysteria2":     "down fingerprint! password! port! protocol! server! sni up",
		"vless-ws-tls":  "ca_sha256 fingerprint host! path! port! protocol! server! sni transport! uuid!",
		"vmess":         "cipher host network! path port! protocol! server! sni tls uuid!",
		TypeEndpoint:    "external_port host!",
		TypePEMPair:     "cert! key!",
	}
	if len(want) != len(fieldSpecs) {
		t.Fatal("unexpected credential type")
	}
	for name, keys := range want {
		var got []string
		for _, r := range credentialRules(name) {
			if r.ok == nil || r.code == "" {
				t.Fatalf("%s missing validation for %s", name, r.name)
			}
			k := r.name
			if r.req {
				k += "!"
			}
			got = append(got, k)
		}
		if strings.Join(got, " ") != keys {
			t.Fatalf("%s field contract changed: %v", name, got)
		}
	}
}
