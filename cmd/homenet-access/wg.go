// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// Adapters supply verified identities, never credentials. A name prefix
// alone cannot establish device ownership or justify a firewall change.
type adapter interface{ discover(string) link }
type wireguard struct{}

var adapters = map[string]adapter{"wg": wireguard{}}

type endpoint struct{ IP, Port, Local string }
type link struct {
	Server, Gateway string
	Peers           map[string]string
	Outer           []endpoint
}
type grant struct {
	Label    string `json:",omitempty"`
	Identity string
	LAN      []string
}
type profile struct {
	Kind, Server, LAN string
	Clients           map[string]grant
}
type profiles map[string]profile
type view struct {
	Labels   map[string]string   `json:"labels,omitempty"`
	Device   string              `json:"device"`
	Revision string              `json:"revision"`
	Gateway  string              `json:"gateway"`
	Clients  map[string][]string `json:"clients"`
}
type core struct{ Tun, DNS, Mark, Probe string }

func need(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}
func sum(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func encode(v any) string { b, e := json.Marshal(v); need(e == nil, "encode"); return string(b) }
func keys[T any](m map[string]T) []string {
	v := []string{}
	for k := range m {
		v = append(v, k)
	}
	sort.Strings(v)
	return v
}
func call(in string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, _, rc, e := platform.ExecRunner{}.Run(ctx, args[0], args[1:], []byte(in))
	need(e == nil && rc == 0, "failed "+args[0])
	return strings.TrimSpace(string(b))
}
func run(args ...string) string { return call("", args...) }

var nameRX = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$")

func iface(s string) string {
	need(nameRX.MatchString(s) && s != "lo" && s != "all", "invalid interface")
	return s
}

var private = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}

func network(s string) netip.Prefix {
	p, e := netip.ParsePrefix(s)
	need(e == nil && p == p.Masked(), "invalid prefix")
	for _, r := range private {
		b := netip.MustParsePrefix(r)
		if b.Contains(p.Addr()) && p.Bits() >= b.Bits() {
			return p
		}
	}
	panic("private IPv4 only")
}
func (wireguard) discover(dev string) link {
	get := func(k string) string { return run("wg", "show", iface(dev), k) }
	pub := get("public-key")
	need(len(pub) == 44, "missing WG identity")
	addr := strings.Fields(run("ip", "-o", "-4", "addr", "show", "dev", dev, "scope", "global"))
	need(len(addr) > 3 && strings.Count(strings.Join(addr, " "), " inet ") == 1, "WG gateway")
	gw := strings.Split(addr[3], "/")[0]
	network(gw + "/32")
	l := link{sum(pub), gw, map[string]string{}, nil}
	for _, row := range strings.Split(get("allowed-ips"), "\n") {
		f := strings.Fields(row)
		need(len(f) == 2 && len(f[0]) == 44, "single WG address required")
		p := network(f[1])
		h := p.Addr().String()
		need(p.Bits() == 32 && h != gw && l.Peers[h] == "", "unique WG /32 required")
		l.Peers[h] = sum(f[0])
	}
	need(len(l.Peers) > 0 && len(l.Peers) <= 32, "WG peer limit")
	local := get("listen-port")
	n, e := strconv.ParseUint(local, 10, 16)
	need(e == nil && n > 0, "listen port")
	for _, row := range strings.Split(get("endpoints"), "\n") {
		f := strings.Fields(row)
		need(len(f) == 2, "endpoint")
		if f[1] == "(none)" {
			continue
		}
		a, e := netip.ParseAddrPort(f[1])
		need(e == nil && a.Addr().Is4() && a.Port() != 0, "IPv4 endpoint required")
		ip := a.Addr()
		if ip.IsGlobalUnicast() && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
			l.Outer = append(l.Outer, endpoint{ip.String(), strconv.Itoa(int(a.Port())), local})
		}
	}
	sort.Slice(l.Outer, func(i, j int) bool { return encode(l.Outer[i]) < encode(l.Outer[j]) })
	return l
}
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
