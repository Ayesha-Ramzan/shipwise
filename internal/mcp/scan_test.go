package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

func TestScanRootCauses(t *testing.T) {
	var findings []engine.Finding
	add := func(tool, rule string, sev engine.Severity, n int) {
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("%s:%s:%d", tool, rule, i)
			findings = append(findings, engine.Finding{
				ID: id, Tool: tool, RuleID: rule, Title: rule + " title", Severity: sev,
				Category: engine.CategorySecurity, Location: engine.Location{File: "app.js", Line: i + 1},
			})
		}
	}
	add("semgrep", "r-crit", engine.SeverityCritical, 2)
	add("gitleaks", "r-high", engine.SeverityHigh, 4)
	add("semgrep", "r-high2", engine.SeverityHigh, 1)
	add("ruff", "r-med", engine.SeverityMedium, 3)
	add("dept", "r-low", engine.SeverityLow, 5)
	add("dept2", "r-low2", engine.SeverityLow, 1)
	add("osv", "r-med2", engine.SeverityMedium, 1)

	rep := report.Build(engine.Project{Root: "/tmp/x"}, []engine.Result{{
		Tool: "mixed", Status: engine.StatusFail, Findings: findings,
		Categories: []engine.Category{engine.CategorySecurity},
	}}, engine.Score([]engine.Result{{
		Tool: "mixed", Status: engine.StatusFail, Findings: findings,
		Categories: []engine.Category{engine.CategorySecurity},
	}}), report.Options{})

	sum := compactScan(rep)
	if sum.Summary.Findings != len(findings) || len(sum.FindingIDs) != len(findings) {
		t.Fatalf("summary findings %d, ids %d, want %d", sum.Summary.Findings, len(sum.FindingIDs), len(findings))
	}
	wantOrder := []struct {
		tool, rule string
		count      int
	}{{"semgrep", "r-crit", 2}, {"gitleaks", "r-high", 4}, {"semgrep", "r-high2", 1}, {"ruff", "r-med", 3}, {"osv", "r-med2", 1}}
	if len(sum.RootCauses) != len(wantOrder) {
		t.Fatalf("root_causes = %+v", sum.RootCauses)
	}
	for i, w := range wantOrder {
		rc := sum.RootCauses[i]
		if rc.Tool != w.tool || rc.RuleID != w.rule || rc.Count != w.count || rc.Title == "" || rc.FindingID == "" {
			t.Errorf("root cause %d = %+v, want %+v", i, rc, w)
		}
	}
	if sum.Omitted == nil || sum.Omitted.RootCauses != 2 {
		t.Errorf("omitted = %+v, want 2 root causes (7 total, top 5 shown)", sum.Omitted)
	}
	if sum.Truncated {
		t.Error("7 root causes alone should not mark the summary truncated")
	}
}

func TestScanSummarySizeCap(t *testing.T) {
	var findings []engine.Finding
	for i := 0; i < 400; i++ {
		findings = append(findings, engine.Finding{
			ID:     fmt.Sprintf("tool:rule-%d:%s:%d-%s", i%7, strings.Repeat("x", 80), i, strings.Repeat("y", 40)),
			Tool:   "tool-" + strings.Repeat("t", 30),
			RuleID: fmt.Sprintf("rule-%d", i%7),
			Title:  strings.Repeat("very long finding title ", 20),
			Risk:   strings.Repeat("risk text ", 100), Solution: strings.Repeat("solution text ", 100),
			Severity: engine.SeverityCritical, Category: engine.CategorySecurity,
			Location: engine.Location{File: "app.js", Line: i + 1},
		})
	}
	scanners := []engine.Scanner{
		&fake{name: "noisy", res: engine.Result{Status: engine.StatusFail, Findings: findings, Categories: []engine.Category{engine.CategorySecurity}}},
		&fake{name: "missing", res: engine.Result{Status: engine.StatusNotChecked, Reason: strings.Repeat("tool missing and reason is long ", 400), Categories: []engine.Category{engine.CategoryBug}}},
	}
	cs := connect(t, config(t, scanners, project(t)))
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "scan"})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("scan error: %+v", res.Content)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > maxScanBytes {
		t.Fatalf("structured content is %d bytes, cap is %d", len(raw), maxScanBytes)
	}
	var text string
	for _, c := range res.Content {
		if tc, ok := c.(*sdk.TextContent); ok {
			text = tc.Text
		}
	}
	if text == "" {
		t.Fatal("scan returned no text content")
	}
	if len(text) > maxScanBytes {
		t.Fatalf("text content is %d bytes, cap is %d", len(text), maxScanBytes)
	}

	var sum ScanSummary
	if err := json.Unmarshal(raw, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Summary.Findings != 400 || sum.Summary.NotChecked != 1 || sum.Summary.Ran != 1 || sum.Summary.Fail != 1 {
		t.Fatalf("counts changed by trimming: %+v", sum.Summary)
	}
	if !sum.Truncated || sum.Omitted == nil {
		t.Fatalf("expected a truncated summary: truncated=%v omitted=%+v", sum.Truncated, sum.Omitted)
	}
	if len(sum.RootCauses) == 0 || len(sum.RootCauses) > maxRootCauses {
		t.Fatalf("root_causes = %d, want 1..%d", len(sum.RootCauses), maxRootCauses)
	}
	if len(sum.FindingIDs)+sum.Omitted.FindingIDs != 400 {
		t.Fatalf("finding ids %d + omitted %d != 400", len(sum.FindingIDs), sum.Omitted.FindingIDs)
	}
	if len(sum.NotChecked) != 1 || sum.Omitted.NotChecked != 0 {
		t.Fatalf("not_checked = %d, omitted = %d", len(sum.NotChecked), sum.Omitted.NotChecked)
	}
	if len(sum.NotChecked[0].Reason) > maxReasonBytes {
		t.Errorf("not_checked reason not clipped: %d bytes", len(sum.NotChecked[0].Reason))
	}
	if len(sum.FindingIDs) == 0 {
		t.Fatal("no finding id kept for explain_finding")
	}
	// The kept ids still resolve to the full finding detail.
	var ex Explanation
	if msg := call(t, cs, "explain_finding", map[string]any{"finding_id": sum.FindingIDs[0]}, &ex); msg != "" {
		t.Fatal(msg)
	}
	if ex.Finding.ID != sum.FindingIDs[0] || ex.Finding.Risk == "" || ex.Finding.Solution == "" {
		t.Fatalf("explanation = %+v", ex)
	}
}

func TestFitScanSummaryLastResort(t *testing.T) {
	s := ScanSummary{
		SchemaVersion: report.SchemaVersion,
		Project:       engine.Project{Root: strings.Repeat("/very/long/path", 2000)},
		Score:         report.Score{Label: report.ScoreLabel, Overall: report.Tally{Pass: 1, Fail: 2, NotChecked: 3, Total: 6}},
		Summary:       report.Summary{Ran: 3, Pass: 1, Fail: 2, NotChecked: 3, Findings: 100},
		RootCauses:    []RootCause{{Tool: "t", RuleID: "r", Severity: "high", Category: engine.CategorySecurity, Count: 100, Title: "t", FindingID: "id"}},
		FindingIDs:    []string{"id"},
		NotChecked:    []engine.Skipped{{Tool: "t", Reason: "missing"}},
	}
	got := fitScanSummary(s)
	if n := jsonLen(got); n > maxScanBytes {
		t.Fatalf("size %d > cap %d", n, maxScanBytes)
	}
	if !got.Truncated || got.Omitted == nil {
		t.Fatalf("truncated=%v omitted=%+v", got.Truncated, got.Omitted)
	}
	if got.Summary != s.Summary {
		t.Errorf("summary counts changed: %+v", got.Summary)
	}
	if got.Omitted.FindingIDs != 1 || got.Omitted.NotChecked != 1 || got.Omitted.RootCauses != 1 {
		t.Errorf("omitted = %+v, want all three trimmed", got.Omitted)
	}
}
