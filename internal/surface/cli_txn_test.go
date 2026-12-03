// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"strings"
	"testing"
)

// B1 carry-over (e): sync / apply print the warn codes on one line, codes
// only; nothing for none or for the v3 path (nil).
func TestCLIWarnCodesOneLineCodesOnly(t *testing.T) {
	for _, c := range []struct {
		codes []string
		want  string
	}{
		{[]string{"relay_spof", "sensitive_relaxed"}, "[homenet] warn_codes: relay_spof,sensitive_relaxed\n"},
		{[]string{}, ""}, {nil, ""},
	} {
		var out, errb strings.Builder
		cl := &cli{outW: &out, errW: &errb}
		cliWarnCodes(cl, c.codes)
		if out.String() != c.want || errb.Len() != 0 {
			t.Fatalf("%v: %q / %q", c.codes, out.String(), errb.String())
		}
	}
}
