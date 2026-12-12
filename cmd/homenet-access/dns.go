// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Check local listeners without sending a domain to a third-party resolver.
// Redirect verification is independent of socket availability.
func listening(proto, port string) bool {
	f, e := os.Open("/proc/net/" + proto)
	if e != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		a, p, ok := strings.Cut(fields[1], ":")
		if ok && p == port && strings.Trim(a, "0") == "" && ((strings.HasPrefix(proto, "tcp") && fields[3] == "0A") || (strings.HasPrefix(proto, "udp") && fields[3] == "07")) {
			return true
		}
	}
	return false
}
func checkDNS(dns string) {
	n, e := strconv.ParseUint(dns, 10, 16)
	need(e == nil && n > 0, "DNS port")
	port := fmt.Sprintf("%04X", n)
	for _, proto := range []string{"tcp", "udp"} {
		need(listening(proto, port) || listening(proto+"6", port), "missing DNS listener")
	}
}
