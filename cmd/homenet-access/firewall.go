// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"fmt"
	"regexp"
	"strings"
)

const tag = "hnaccess:"

// Match full comment values, never a prefix of somebody else's text.
const marker = `hnaccess:(?:boot|[0-9]+-[a-f0-9]{16})`

var owner = regexp.MustCompile(`(?:^| )(?:--)?comment (?:"` + marker + `"|` + marker + `)(?: |$)`)

type line struct{ Text, Handle string }
type snapshot map[string][]line

// Take a bounded number of snapshots instead of one process per rule.
func readRules(fw4 bool) snapshot {
	s := snapshot{}
	if fw4 {
		for k, c := range chains {
			raw := run("nft", "-a", "-nn", "list", "chain", "inet", "fw4", c)
			for _, r := range strings.Split(raw, "\n") {
				text, h, ok := strings.Cut(strings.TrimSpace(r), " # handle ")
				if !ok || strings.HasPrefix(text, "chain ") {
					continue
				}
				s[k] = append(s[k], line{strings.TrimSpace(text), h})
			}
		}
	} else {
		for _, t := range []string{"filter", "mangle", "nat"} {
			for _, r := range strings.Split(run("iptables-save", "-t", t), "\n") {
				if strings.HasPrefix(r, "-A ") {
					k := t + " " + strings.Fields(r)[1]
					if chains[k] != "" {
						s[k] = append(s[k], line{r, ""})
					}
				}
			}
		}
	}
	return s
}
func id(i int, r rule) string {
	return fmt.Sprintf("%s%d-%s", tag, i, sum(r.Legacy + "|" + r.Native)[:16])
}
func owned(l line) bool {
	return owner.MatchString(l.Text)
}
func (s snapshot) signature(p plan) string {
	var b strings.Builder
	for _, k := range keys(chains) {
		n := 0
		for i, l := range s[k] {
			if !owned(l) {
				continue
			}
			if i != n || i >= len(p[k]) || !strings.Contains(l.Text, id(i, p[k][i])) {
				return ""
			}
			b.WriteString(l.Text + "\n")
			n++
		}
		if n != len(p[k]) {
			return ""
		}
	}
	return sum(b.String())
}
func (s snapshot) replace(p plan, fw4 bool) {
	var b strings.Builder
	for _, t := range []string{"filter", "mangle", "nat"} {
		var batch strings.Builder
		for _, k := range keys(chains) {
			table, c, _ := strings.Cut(k, " ")
			if t != table {
				continue
			}
			prefix := "inet fw4 " + chains[k] + " "
			for _, l := range s[k] {
				if owned(l) {
					if fw4 {
						batch.WriteString("delete rule " + prefix + "handle " + l.Handle + "\n")
					} else {
						batch.WriteString("-D" + l.Text[2:] + "\n")
					}
				}
			}
			for i := len(p[k]) - 1; i >= 0; i-- {
				r := p[k][i]
				if fw4 {
					batch.WriteString("insert rule " + prefix + r.Native + " comment " + encode(id(i, r)) + "\n")
				} else {
					spec := strings.Replace(r.Legacy, " -j ", " -m comment --comment "+id(i, r)+" -j ", 1)
					batch.WriteString("-I " + c + " 1 " + spec + "\n")
				}
			}
		}
		if batch.Len() > 0 {
			if fw4 {
				b.WriteString(batch.String())
			} else {
				b.WriteString("*" + t + "\n" + batch.String() + "COMMIT\n")
			}
		}
	}
	if b.Len() == 0 {
		return
	}
	if fw4 {
		call(b.String(), "nft", "-c", "-f", "-")
		call(b.String(), "nft", "-f", "-")
	} else {
		call(b.String(), "iptables-restore", "-w", "3", "-n", "-t")
		call(b.String(), "iptables-restore", "-w", "3", "-n")
	}
}
