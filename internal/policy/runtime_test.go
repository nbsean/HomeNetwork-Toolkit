package policy

import (
	"strings"
	"testing"
)

func TestParseRuntimePolicyLimits(t *testing.T) {
	root, err := ParseRuntimePolicy([]byte("proxy-groups:\n  - name: \"g\"\n    type: select\n"))
	if err != nil {
		t.Fatalf("valid runtime config rejected: %v", err)
	}
	if _, err := RuntimePolicyRootMap(root); err != nil {
		t.Fatalf("root mapping: %v", err)
	}

	oversize := make([]byte, MaxRuntimePolicyBytes+1)
	for i := range oversize {
		oversize[i] = 'a'
	}
	if _, err := ParseRuntimePolicy(oversize); err != ErrRuntimePolicyTooLarge {
		t.Fatalf("oversize error = %v, want ErrRuntimePolicyTooLarge", err)
	}

	var b strings.Builder
	b.WriteString("anchor: &a value\n")
	for i := 0; i < MaxYAMLAliases+1; i++ {
		b.WriteString("k")
		b.WriteString(strings.Repeat("x", i%5))
		b.WriteString(": *a\n")
	}
	if _, err := ParseRuntimePolicy([]byte(b.String())); err == nil ||
		!strings.Contains(err.Error(), "别名数量超限") {
		t.Fatalf("alias bomb error = %v, want alias cap rejection", err)
	}

	var ok strings.Builder
	ok.WriteString("anchor: &a value\n")
	for i := 0; i < MaxYAMLAliases; i++ {
		ok.WriteString("k")
		ok.WriteString(strings.Repeat("y", i%5))
		ok.WriteString(": *a\n")
	}
	if _, err := ParseRuntimePolicy([]byte(ok.String())); err != nil {
		t.Fatalf("alias count at cap rejected: %v", err)
	}
}
