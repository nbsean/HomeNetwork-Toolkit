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
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/accesspolicy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Discovery alone never authorizes interface management. A future read-only
// adapter can report ownership conflicts without exposing a setup option.
type adapter interface {
	devices() []string
}

// Management requires a verified server and peer identities, never credentials.
type managedAdapter interface {
	adapter
	discover(string) link
	handshake(device, identity string) int64
	checkAttach(string)
}

const defaultKind = "wg"

func driver(kind string) managedAdapter {
	a, ok := adapters[kind].(managedAdapter)
	need(kind != "" && ok, "unsupported adapter")
	return a
}

// Only an unambiguous driver may claim a new device. Existing profiles
// remain bound to their recorded kind and server identity.
func candidates() map[string]string {
	out := map[string]string{}
	for kind, a := range adapters {
		for _, d := range a.devices() {
			if !nameRX.MatchString(d) || d == "lo" || d == "all" {
				continue
			}
			if _, ok := out[d]; ok {
				out[d] = ""
			} else {
				out[d] = kind
			}
		}
	}
	return out
}

var adapters = map[string]adapter{defaultKind: wireguard{}}

type endpoint struct{ IP, Port, Local string }
type link struct {
	Server, Gateway string
	Peers           map[string]string
	Outer           []endpoint
}

// Validate the complete identity binding at the adapter boundary. An empty
// peer set permits revocation after the last peer leaves, but a missing
// snapshot must never be interpreted as permission to prune every grant.
func (l link) validate() {
	need(l.Server != "" && l.Peers != nil && len(l.Peers) <= 32, "invalid interface identity")
	network(l.Gateway + "/32")
	seen := map[string]bool{l.Server: true}
	for h, id := range l.Peers {
		network(h + "/32")
		need(h != l.Gateway && id != "" && !seen[id], "invalid peer identity")
		seen[id] = true
	}
}

type grant struct {
	Pins     map[string]string `json:",omitempty"`
	Label    string            `json:",omitempty"`
	Identity string
	LAN      []string
}
type profile struct {
	Kind, Server, LAN string
	Clients           map[string]grant
}
type profiles map[string]profile
type view struct {
	Suspended map[string][]string `json:"suspended,omitempty"`
	Labels    map[string]string   `json:"labels,omitempty"`
	Device    string              `json:"device"`
	Revision  string              `json:"revision"`
	Gateway   string              `json:"gateway"`
	Clients   map[string][]string `json:"clients"`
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

func network(s string) netip.Prefix {
	p, e := netip.ParsePrefix(s)
	need(e == nil && p == p.Masked(), "invalid prefix")
	need(p.Addr().Is4() && accesspolicy.Private(p), "private IPv4 only")
	return p
}
