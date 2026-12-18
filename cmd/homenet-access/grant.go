// SPDX-License-Identifier: GPL-3.0-or-later
package main

// Web changes are limited to a single client of a dedicated interface
// already authorized locally. No device, files, keys or commands are created.
type update struct {
	Pins     map[string]string `json:"pins"`
	Label    *string           `json:"label"`
	Device   string            `json:"device"`
	Peer     string            `json:"peer"`
	Revision string            `json:"revision"`
	LAN      []string          `json:"lan"`
}

// Include live peer identity even if that client has no grants. Do not
// invalidate a dialog for a normal endpoint roam.
func revision(dev string, p profile, l link) string {
	return sum(encode([]any{dev, p, l.Server, l.Gateway, l.Peers}))
}
func (u update) apply(p profile, l link) profile {
	driver(p.Kind)
	need(l.Server != "" && l.Server == p.Server && l.Peers[u.Peer] != "", "unknown peer")
	need(revision(u.Device, p, l) == u.Revision, "stale grant")
	need(u.LAN != nil && len(u.LAN) <= 16, "invalid grant")
	seen := map[string]bool{}
	for _, n := range u.LAN {
		network(n)
		need(!seen[n], "duplicate grant")
		seen[n] = true
	}
	// Copy before editing so recovery still has the previous policy.
	clients := map[string]grant{}
	for h, g := range p.Clients {
		if h != u.Peer {
			clients[h] = g
		}
	}
	name := ""
	if old := p.Clients[u.Peer]; old.Identity == l.Peers[u.Peer] {
		name = old.Label
	}
	if u.Label != nil {
		name = label(*u.Label)
	}
	if len(u.LAN) > 0 || name != "" {
		clients[u.Peer] = grant{Identity: l.Peers[u.Peer], LAN: u.LAN, Label: name}
	}
	p.Clients = clients
	return p
}
