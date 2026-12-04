package txn

import "testing"

// TestV3LKGLogLineUnchanged pins the v3 LKG log line byte for byte (T-C
// V2-2; wording made neutral in v1.4 P1 F09, T-C); the v4 line is neutral.
func TestV3LKGLogLineUnchanged(t *testing.T) {
	e := &Engine{}
	want := "\u5df2\u5907\u4efd 2 \u4efd\u6709\u6548\u4e0a\u6e38\u8ba2\u9605\u7f13\u5b58\u81f3 LKG \u76ee\u5f55: /x/.lkg (chmod 600)"
	if got := e.lkgSavedLine(2, "/x/.lkg"); got != want {
		t.Fatalf("v3 LKG line changed: %q", got)
	}
	e.v4 = &v4State{}
	v4 := e.lkgSavedLine(2, "/x/.lkg")
	if v4 != "\u5df2\u5907\u4efd 2 \u4efd\u6709\u6548\u8ba2\u9605\u7f13\u5b58\u81f3 LKG \u76ee\u5f55: /x/.lkg (chmod 600)" {
		t.Fatalf("v4 LKG line: %q", v4)
	}
}
