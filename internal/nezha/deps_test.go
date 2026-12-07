// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import "testing"

// v2.3.0: the VPS scripts' dependency check (exit 10) becomes a closed reason.
func TestMissingDeps(t *testing.T) {
	for in, want := range map[string]string{
		"homenet-nodes: missing_dependency docker\n":                   "docker",
		"x\nhomenet-discover: missing_dependency python3 ss openssl\n": "python3,ss,openssl",
		"homenet-nodes: missing_dependency python3>=3.7\n":             "python3>=3.7",
		"homenet-nodes: missing_dependency docker $(id)\n":             "",
		"homenet-nodes: missing_dependency\n":                          "",
		"homenet-nodes: error: something else\n":                       "",
	} {
		if got := missingDeps(in); got != want {
			t.Fatalf("%q: %q want %q", in, got, want)
		}
	}
}
