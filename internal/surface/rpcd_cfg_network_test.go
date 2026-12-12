// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/inbound"
)

func TestQuickAddresses(t *testing.T) {
	lines := ""
	for _, a := range []string{"127.0.0.1", "10.0.0.1", "100.64.2.1", "198.18.0.2", "192.0.2.1", "203.0.113.1", "255.255.255.255", "8.8.8.8", "8.8.8.8"} {
		lines += "2: wan inet " + a + "/32 scope global\n"
	}
	for _, a := range []string{"2001:db8::1", "fd00::1", "fe80::1", "::1", "2001:4860::1"} {
		lines += "3: lan inet6 " + a + "/64 scope global\n"
	}
	lines += "4: wg0 inet 10.20.30.1/24 scope global\n5: tailscale0 inet 100.100.100.2/32 scope global\n6: wan inet6 2400::1/64 scope global temporary\n"
	a, v := accessHosts(lines)
	if strings.Join(a, ",") != "8.8.8.8,2001:4860::1" || strings.Join(v, ",") != "10.20.30.1,100.100.100.2" {
		t.Fatal("address classification")
	}
}
func TestQuickDomains(t *testing.T) {
	get := func(k string) string {
		if strings.Contains(k, "password") || strings.Contains(k, "token") {
			t.Fatal("unexpected option")
		}
		return map[string]string{"ddns.@service[0]": "service", "ddns.@service[0].enabled": "1", "ddns.@service[0].lookup_host": "home.example.org", "ddns.@service[0].use_ipv6": "1", "ddns.@service[1]": "service", "ddns.@service[1].enabled": "0", "ddns.@service[1].domain": "old.example.org", "ddns.@service[2]": "service", "ddns.@service[2].enabled": "1", "ddns.@service[2].domain": "https://invalid/secret"}[k]
	}
	d := inboundDDNS(get)
	if len(d) != 1 || !d["home.example.org"] {
		t.Fatal("invalid DDNS selection")
	}
}
func TestQuickVerification(t *testing.T) {
	l := inbound.Listener{ID: "house", Mode: "public"}
	for raw, available := range map[string]bool{"{\"connections\":null}\n200": true, "{\"connections\":[]}\n200": true, "{}\n200": false} {
		if result := observedEntry(raw, l); result["available"] != available || result["observed"] != false {
			t.Fatal(result)
		}
	}
	raw := `{"connections":[{"metadata":{"inboundName":"hn_in_house","sourceIP":"8.8.8.8"},"download":42}]}` + "\n200"
	for _, tc := range []struct {
		body string
		want bool
	}{{raw, true}, {strings.Replace(raw, "8.8.8.8", "192.168.1.2", 1), false}, {strings.Replace(raw, "house", "other", 1), false}, {strings.Replace(raw, ":42", ":0", 1), false}, {"error", false}} {
		z := observedEntry(tc.body, l)
		if z["observed"] != tc.want || len(z) != 2 {
			t.Fatal(z)
		}
	}
}
