package engine

import "testing"

func TestParseSeverity(t *testing.T) {
	cases := map[string]Severity{
		"CRITICAL": SeverityCritical,
		"ERROR":    SeverityHigh,
		"warning":  SeverityMedium,
		"note":     SeverityLow,
		"info":     SeverityInfo,
		// An unknown label must not be downgraded to info: it could hide a real problem.
		"something-new": SeverityMedium,
	}
	for in, want := range cases {
		if got := ParseSeverity(in); got != want {
			t.Errorf("ParseSeverity(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestSeverityString(t *testing.T) {
	if SeverityCritical.String() != "critical" || Severity(99).String() != "severity(99)" {
		t.Fatal("unexpected severity names")
	}
}

func TestFindingKeyIgnoresTool(t *testing.T) {
	a := Finding{Tool: "semgrep", RuleID: "sqli", Category: CategorySecurity, Location: Location{File: "a.js", Line: 3}}
	b := a
	b.Tool = "other"
	if a.Key() != b.Key() {
		t.Fatalf("same problem from two tools must dedupe: %q vs %q", a.Key(), b.Key())
	}
	b.Location.Line = 4
	if a.Key() == b.Key() {
		t.Fatal("different lines must not dedupe")
	}
}
