package engine

import (
	"reflect"
	"testing"
)

func TestDedupe(t *testing.T) {
	at := func(file string, line int) Location { return Location{File: file, Line: line} }
	in := []Finding{
		{Tool: "t1", RuleID: "sqli", Category: CategorySecurity, Location: at("b.js", 3), Severity: SeverityMedium},
		{Tool: "t2", RuleID: "sqli", Category: CategorySecurity, Location: at("b.js", 3), Severity: SeverityCritical},
		{Tool: "t3", RuleID: "sqli", Category: CategorySecurity, Location: at("b.js", 3), Severity: SeverityHigh},
		{Tool: "t1", RuleID: "xss", Category: CategorySecurity, Location: at("a.js", 9), Severity: SeverityHigh},
		{Tool: "t1", RuleID: "xss", Category: CategorySecurity, Location: at("a.js", 2), Severity: SeverityHigh},
		{Tool: "t1", RuleID: "dead", Category: CategoryBug, Location: at("a.js", 1), Severity: SeverityLow},
	}
	got := Dedupe(in)
	want := []string{"t2 b.js:3", "t1 a.js:2", "t1 a.js:9", "t1 a.js:1"}
	var gotIDs []string
	for _, f := range got {
		gotIDs = append(gotIDs, f.Tool+" "+f.Location.String())
	}
	if !reflect.DeepEqual(gotIDs, want) {
		t.Fatalf("Dedupe = %v, want %v", gotIDs, want)
	}
	if len(Dedupe(nil)) != 0 {
		t.Fatal("Dedupe(nil) must be empty")
	}
}

func TestScore(t *testing.T) {
	sec := Finding{RuleID: "r", Category: CategorySecurity}
	cases := []struct {
		name       string
		results    []Result
		overall    Tally
		pct        int
		ok         bool
		categories map[Category]Tally
		skipped    int
	}{
		{name: "no checks has no score", ok: false, categories: map[Category]Tally{}},
		{
			name: "not checked never counts as pass",
			results: []Result{
				{Tool: "a", Status: StatusPass, Categories: []Category{CategorySecret}},
				{Tool: "b", Status: StatusNotChecked, Reason: "missing", Categories: []Category{CategorySecret}},
			},
			overall: Tally{Pass: 1, NotChecked: 1}, pct: 50, ok: true, skipped: 1,
			categories: map[Category]Tally{CategorySecret: {Pass: 1, NotChecked: 1}},
		},
		{
			name:    "only not checked is zero, not 100",
			results: []Result{{Tool: "a", Status: StatusNotChecked, Reason: "x"}},
			overall: Tally{NotChecked: 1}, pct: 0, ok: true, skipped: 1, categories: map[Category]Tally{},
		},
		{
			name:    "unknown status is not checked",
			results: []Result{{Tool: "a", Status: "weird"}},
			overall: Tally{NotChecked: 1}, pct: 0, ok: true, skipped: 1, categories: map[Category]Tally{},
		},
		{
			name: "fail only in the area with findings; floor never rounds up",
			results: []Result{
				{Tool: "a", Status: StatusFail, Findings: []Finding{sec}, Categories: []Category{CategoryBug}},
				{Tool: "b", Status: StatusPass}, {Tool: "c", Status: StatusPass},
			},
			overall: Tally{Pass: 2, Fail: 1}, pct: 66, ok: true,
			categories: map[Category]Tally{CategorySecurity: {Fail: 1}, CategoryBug: {Pass: 1}},
		},
		{
			name:    "fail without findings fails all its areas",
			results: []Result{{Tool: "a", Status: StatusFail, Categories: []Category{CategoryBug, CategoryTest}}},
			overall: Tally{Fail: 1}, pct: 0, ok: true,
			categories: map[Category]Tally{CategoryBug: {Fail: 1}, CategoryTest: {Fail: 1}},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sc := Score(c.results)
			pct, ok := sc.Overall.Percent()
			if sc.Overall != c.overall || pct != c.pct || ok != c.ok {
				t.Fatalf("overall %+v %d%% ok=%v, want %+v %d%% ok=%v", sc.Overall, pct, ok, c.overall, c.pct, c.ok)
			}
			if !reflect.DeepEqual(sc.Categories, c.categories) {
				t.Fatalf("categories %+v, want %+v", sc.Categories, c.categories)
			}
			if len(sc.NotChecked) != c.skipped {
				t.Fatalf("not checked list %v, want %d entries", sc.NotChecked, c.skipped)
			}
		})
	}
}
