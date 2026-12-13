// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/accesspolicy"
)

type rule struct{ Legacy, Native string }
type plan map[string][]rule

var chains = map[string]string{"filter INPUT": "input", "filter FORWARD": "forward", "nat PREROUTING": "dstnat", "mangle PREROUTING": "mangle_prerouting", "mangle OUTPUT": "mangle_output"}

func (p plan) add(chain, legacy, native string) { p[chain] = append(p[chain], rule{legacy, native}) }
func (p plan) block(dev string) {
	// Also precede the system ESTABLISHED accept in the return direction.
	p.add("filter FORWARD", "-o "+dev+" -j DROP", "oifname "+encode(dev)+" drop")
	for _, k := range []string{"filter INPUT", "filter FORWARD", "mangle PREROUTING"} {
		p.add(k, "-i "+dev+" -j DROP", "iifname "+encode(dev)+" drop")
	}
}

// All devices share the same ordered plan. Reset marks before identifying
// known peers. Common denials and DNS redirects are emitted once per link.
func (p plan) attach(dev, lan string, c core, v view, outer []endpoint) {
	const pre = "mangle PREROUTING"
	const forward = "filter FORWARD"
	a, b := "-i "+dev+" ", "iifname "+encode(dev)+" "
	mark, match := "-m mark --mark "+c.Mark+" ", "meta mark "+c.Mark+" "
	p.add(pre, a+"-j MARK --set-xmark 0x0/0xffffffff", b+"meta mark set 0")
	for _, h := range keys(v.Clients) {
		p.add(pre, a+"-s "+h+"/32 -j MARK --set-xmark "+c.Mark+"/0xffffffff", b+"ip saddr "+h+" meta mark set "+c.Mark)
	}
	p.add(pre, a+"-m mark ! --mark "+c.Mark+" -j DROP", b+"meta mark != "+c.Mark+" drop")
	for _, proto := range []string{"udp", "tcp"} {
		x, y := a+"-p "+proto+" --dport ", b+proto+" dport "
		p.add(pre, x+"53 -j ACCEPT", y+"53 accept")
		p.add("nat PREROUTING", x+"53 -j REDIRECT --to-ports "+c.DNS, y+"53 redirect to :"+c.DNS)
		p.add("filter INPUT", x+c.DNS+" -m conntrack --ctstate DNAT --ctorigdstport 53 -j ACCEPT", y+c.DNS+" ct status dnat ct original proto-dst 53 accept")
	}
	p.add("nat PREROUTING", a+"-j ACCEPT", b+"accept")
	p.add(pre, a+"-m addrtype --dst-type LOCAL -j DROP", b+"fib daddr type local drop")
	for _, h := range keys(v.Clients) {
		p.add(pre, a+"-d "+h+"/32 -j DROP", b+"ip daddr "+h+" drop")
	}
	for _, h := range keys(v.Clients) {
		for _, n := range v.Clients[h] {
			x, y := a+"-s "+h+"/32 -d "+n+" ", b+"ip saddr "+h+" ip daddr "+n+" "
			// Clear the TUN selection on explicitly authorized LAN traffic.
			p.add(pre, x+"-j MARK --set-xmark 0x0/0xffffffff", y+"meta mark set 0")
			p.add(pre, x+"-j ACCEPT", y+"accept")
			p.add(forward, x+"-o "+lan+" -j ACCEPT", y+"oifname "+encode(lan)+" accept")
			p.add(forward, "-i "+lan+" -o "+dev+" -s "+n+" -d "+h+"/32 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", "iifname "+encode(lan)+" oifname "+encode(dev)+" ip saddr "+n+" ip daddr "+h+" ct state established,related accept")
		}
	}
	for _, n := range accesspolicy.InterfaceDenials() {
		p.add(pre, a+"-d "+n+" -j DROP", b+"ip daddr "+n+" drop")
	}
	for _, proto := range []string{"udp", "tcp"} {
		p.add(pre, a+"-p "+proto+" -j ACCEPT", b+"meta l4proto "+proto+" accept")
	}
	p.add(forward, a+"-p udp --dport 443 -j DROP", b+"udp dport 443 drop")
	p.add(forward, a+mark+"-o "+c.Tun+" -j ACCEPT", b+match+"oifname "+encode(c.Tun)+" accept")
	p.add(forward, "-i "+c.Tun+" -o "+dev+" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", "iifname "+encode(c.Tun)+" oifname "+encode(dev)+" ct state established,related accept")
	p.block(dev)
	for _, o := range outer {
		p.add("mangle OUTPUT", "-p udp --sport "+o.Local+" -d "+o.IP+"/32 --dport "+o.Port+" -j ACCEPT", "udp sport "+o.Local+" ip daddr "+o.IP+" udp dport "+o.Port+" accept")
	}
}
func verifyRoute(dev, h string, c core) {
	r := run("ip", "-4", "route", "get", c.Probe, "from", h, "iif", dev, "mark", c.Mark)
	need(strings.Contains(" "+r+" ", " dev "+c.Tun+" "), "TUN not ready")
}
