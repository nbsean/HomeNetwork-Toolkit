// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

func inspect(fw4 bool) core {
	var x struct {
		Tun struct {
			Enable bool
			Device string
		}
		DNS struct {
			Enable bool
			Listen string
			Mode   string `yaml:"enhanced-mode"`
			Fake   string `yaml:"fake-ip-range"`
		}
	}
	b, e := policy.LoadRuntimePolicyFile("/etc/openclash/HomeNet-v4.yaml")
	need(e == nil && b.Decode(&x) == nil, "OpenClash config")
	dns, e := netip.ParseAddrPort(x.DNS.Listen)
	need(e == nil && dns.Addr().String() == "0.0.0.0" && dns.Port() >= 1024 && dns.Port() != 8090 && dns.Port() != 9090, "DNS listener")
	p, e := netip.ParsePrefix(x.DNS.Fake)
	need(e == nil && p.Bits() >= 15 && p.Bits() <= 28 && netip.MustParsePrefix("198.18.0.0/15").Contains(p.Addr()) && x.DNS.Enable && x.DNS.Mode == "fake-ip" && x.Tun.Enable, "TUN and Fake-IP required")
	var raw string
	if fw4 {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		for _, chain := range []string{"openclash_mangle", "openclash"} {
			b, _, rc, err := platform.ExecRunner{}.Run(ctx, "nft", []string{"list", "chain", "inet", "fw4", chain}, nil)
			if err == nil && rc == 0 {
				raw = string(b)
				break
			}
		}
	} else {
		raw = run("iptables", "-w", "3", "-t", "mangle", "-S", "openclash")
	}
	ms := regexp.MustCompile(`(?:mark set |--set-xmark )(0x[0-9a-f]+|[0-9]+)\b`).FindAllStringSubmatch(raw, -1)
	mark := ""
	for _, m := range ms {
		n, e := strconv.ParseUint(m[1], 0, 32)
		v := fmt.Sprintf("0x%x", n)
		need(e == nil && n != 0 && (mark == "" || v == mark), "ambiguous mark")
		mark = v
	}
	need(mark != "", "missing TUN mark")
	return core{iface(x.Tun.Device), strconv.Itoa(int(dns.Port())), mark, p.Masked().Addr().Next().Next().String()}
}
