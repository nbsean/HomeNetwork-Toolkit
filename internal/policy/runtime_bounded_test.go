package policy

import (
	"strings"
	"testing"
)

// V2-1 bounded YAML entry for the domain packages.

func TestParseBoundedYAMLMapsScalarsAndSequences(t *testing.T) {
	n, err := ParseBoundedYAML([]byte("a: \"x\"\nb: 2\nc:\n  - 1\n  - \"y\"\nd: {}\ne: null\n"), 1024, 0)
	if err != nil || n.Kind != YMap || strings.Join(n.Keys, ",") != "a,b,c,d,e" {
		t.Fatalf("parse: %v", err)
	}
	if n.Vals[0].Tag != "!!str" || n.Vals[1].Tag != "!!int" || n.Vals[2].Kind != YSeq || len(n.Vals[2].Items) != 2 ||
		n.Vals[3].Kind != YMap || n.Vals[4].Tag != "!!null" {
		t.Fatalf("node shapes wrong")
	}
}

func TestParseBoundedYAMLRejectsHostileDocuments(t *testing.T) {
	deep := strings.Repeat("[", 40) + strings.Repeat("]", 40)
	cases := map[string]string{
		"alias":       "a: &x 1\nb: *x\n",
		"anchor only": "a: &x 1\n",
		"merge":       "a: {b: 1}\nc:\n  <<: {d: 2}\n",
		"two docs":    "a: 1\n---\nb: 2\n",
		"dup key":     "a: 1\na: 2\n",
		"non-str key": "1: a\n",
		"complex key": "? [a]\n: 1\n",
		"deep":        deep,
		"garbage":     "a: [\n",
		"empty":       "",
	}
	for name, doc := range cases {
		if _, err := ParseBoundedYAML([]byte(doc), 1024, 0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseBoundedYAML([]byte("a: "+strings.Repeat("x", 100)), 50, 0); err == nil {
		t.Fatal("size limit not enforced")
	}
}

func TestParseBoundedYAMLLimitClampsToRuntimeCeilings(t *testing.T) {
	big := []byte("a: " + strings.Repeat("x", MaxRuntimePolicyBytes))
	if _, err := ParseBoundedYAML(big, 1<<30, 0); err == nil {
		t.Fatal("byte ceiling above 4 MiB must be clamped")
	}
	var b strings.Builder
	b.WriteString("x: &a 1\n")
	for i := 0; i < MaxYAMLAliases+1; i++ {
		b.WriteString("k" + strings.Repeat("z", i+1) + ": *a\n")
	}
	if _, err := ParseBoundedYAML([]byte(b.String()), 1<<20, 1000); err == nil {
		t.Fatal("alias ceiling above 64 must be clamped")
	}
}
