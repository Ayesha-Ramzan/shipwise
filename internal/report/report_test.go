package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/")

var allFormats = []string{"terminal", "json", "html", "sarif"}

var fixedNow = time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)

// fixture is one scan as the CLI would hand it to the report.
type fixture struct {
	project engine.Project
	results []engine.Result
	before  *engine.Scorecard
	fixes   map[string]Fix
}

const sqliDiff = `--- a/src/db.js
+++ b/src/db.js
@@ -12,1 +12,1 @@
-  db.query("SELECT * FROM users WHERE id = " + id);
+  db.query("SELECT * FROM users WHERE id = ?", [id]);
`

func fixtures() map[string]fixture {
	proj := engine.Project{Root: "/work/shop", Languages: []string{"javascript"}, Frameworks: []string{"express"}}
	sqli := engine.Finding{ID: "semgrep|sqli|src/db.js:12", Tool: "semgrep", RuleID: "sqli",
		Title: "SQL query built from user input", Risk: "An attacker can read or change any row in the database.",
		Solution: "Use a parameterized query.", Severity: engine.SeverityCritical, Category: engine.CategorySecurity,
		Location: engine.Location{File: "src/db.js", Line: 12}, CWE: []string{"CWE-89"}, OWASP: []string{"A03:2021"}}
	// The same problem from a second tool must show once.
	sqliDup := sqli
	sqliDup.Tool, sqliDup.Severity = "other", engine.SeverityHigh
	secret := engine.Finding{ID: "gitleaks|aws-key|.env:3", Tool: "gitleaks", RuleID: "aws-key",
		Title: "AWS access key committed", Risk: "Anyone with the repo can use the key.", Solution: "Revoke the key and load it from the environment.",
		Severity: engine.SeverityHigh, Category: engine.CategorySecret, Location: engine.Location{File: ".env", Line: 3}}
	dep := engine.Finding{ID: "osv|GHSA-x|package-lock.json", Tool: "osv-scanner", RuleID: "GHSA-x",
		Title: "lodash 4.17.20 has a known prototype pollution bug", Severity: engine.SeverityMedium,
		Category: engine.CategoryDependency, Location: engine.Location{File: "package-lock.json"},
		Remedy: &engine.Remedy{Kind: engine.RemedyUpgrade, Ecosystem: "npm", Package: "lodash", From: "4.17.20", To: "4.17.21"}}

	full := []engine.Result{
		{Tool: "semgrep", Status: engine.StatusFail, Findings: []engine.Finding{sqli}, Categories: []engine.Category{engine.CategorySecurity, engine.CategoryBug}},
		{Tool: "other", Status: engine.StatusFail, Findings: []engine.Finding{sqliDup}},
		{Tool: "gitleaks", Status: engine.StatusFail, Findings: []engine.Finding{secret}, Categories: []engine.Category{engine.CategorySecret}},
		{Tool: "osv-scanner", Status: engine.StatusFail, Findings: []engine.Finding{dep}, Categories: []engine.Category{engine.CategoryDependency}},
		{Tool: "biome", Status: engine.StatusPass, Categories: []engine.Category{engine.CategoryBug}},
		{Tool: "ruff", Status: engine.StatusNotChecked, Reason: "ruff not installed", Categories: []engine.Category{engine.CategoryBug}},
	}
	allPass := []engine.Result{
		{Tool: "gitleaks", Status: engine.StatusPass, Categories: []engine.Category{engine.CategorySecret}},
		{Tool: "biome", Status: engine.StatusPass, Categories: []engine.Category{engine.CategoryBug}},
	}
	// Fake earlier run for the before → after layout: more failures, and an area (config) that
	// only the earlier run had.
	before := engine.Score(append(append([]engine.Result{}, full...),
		engine.Result{Tool: "headers", Status: engine.StatusFail, Categories: []engine.Category{engine.CategoryConfig}}))

	return map[string]fixture{
		"full": {project: proj, results: full, fixes: map[string]Fix{
			sqli.ID: {Status: FixSuggested, Diff: sqliDiff, Note: "use a parameterized query"},
		}},
		"empty":        {project: engine.Project{Root: "/work/empty"}},
		"all_pass":     {project: proj, results: allPass},
		"before_after": {project: proj, results: allPass, before: &before},
	}
}

func render(t *testing.T, f fixture, format string, color bool) string {
	t.Helper()
	var buf bytes.Buffer
	opts := Options{Now: fixedNow, Color: color, Before: f.before, Fixes: f.fixes, ToolVersion: "test"}
	card := engine.Score(f.results)
	var err error
	switch format {
	case "json":
		err = JSON(&buf, f.project, f.results, card, opts)
	case "html":
		err = WriteHTML(&buf, f.project, f.results, card, opts)
	case "sarif":
		err = WriteSARIF(&buf, f.project, f.results, card, opts)
	default:
		err = Terminal(&buf, f.project, f.results, card, opts)
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestGolden(t *testing.T) {
	for name, f := range fixtures() {
		for _, format := range allFormats {
			t.Run(name+"/"+format, func(t *testing.T) {
				got := render(t, f, format, false)
				ext := map[string]string{"terminal": ".txt", "json": ".json", "html": ".html", "sarif": ".sarif"}[format]
				path := filepath.Join("testdata", name+ext)
				if *update {
					if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("%v (run go test ./internal/report -update to create it)", err)
				}
				if got != string(want) {
					t.Errorf("output differs from %s (rerun with -update if intended)\n--- got ---\n%s", path, got)
				}
			})
		}
	}
}

// TestWording enforces the product rule: Shipwise output never claims the code is secure or safe,
// and never prints a "100%" score.
func TestWording(t *testing.T) {
	for name, f := range fixtures() {
		for _, format := range allFormats {
			for _, color := range []bool{false, true} {
				out := strings.ToLower(render(t, f, format, color))
				for _, banned := range []string{"secure", "safe", "100%"} {
					if strings.Contains(out, banned) {
						t.Errorf("%s/%s (color=%v) contains %q", name, format, color, banned)
					}
				}
			}
		}
	}
	if !strings.Contains(render(t, fixtures()["all_pass"], "terminal", false), ScoreLabel) {
		t.Errorf("terminal report must name the score %q", ScoreLabel)
	}
}

func TestColor(t *testing.T) {
	f := fixtures()["full"]
	if plain := render(t, f, "terminal", false); strings.Contains(plain, "\x1b[") {
		t.Error("Color=false must not print ANSI codes")
	}
	colored := render(t, f, "terminal", true)
	if !strings.Contains(colored, ansiMag+ansiBold+"CRITICAL") || !strings.Contains(colored, ansiReset) {
		t.Errorf("Color=true must color severity headings:\n%q", colored)
	}
	if strings.Contains(render(t, f, "json", true), "\x1b[") {
		t.Error("JSON must never contain ANSI codes")
	}
}

func TestJSONSchema(t *testing.T) {
	cases := []struct {
		name        string
		fixture     string
		wantPercent any // float64 or nil
		wantBefore  bool
		findings    int
	}{
		{"no checks has null percent", "empty", nil, false, 0},
		{"full: dedupe and floor", "full", float64(16), false, 3},
		{"before present only when given", "before_after", float64(100), true, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal([]byte(render(t, fixtures()[c.fixture], "json", false)), &doc); err != nil {
				t.Fatal(err)
			}
			if doc["schema_version"] != float64(SchemaVersion) {
				t.Errorf("schema_version = %v", doc["schema_version"])
			}
			score := doc["score"].(map[string]any)
			if score["label"] != ScoreLabel {
				t.Errorf("label = %v", score["label"])
			}
			if got := score["overall"].(map[string]any)["percent"]; got != c.wantPercent {
				t.Errorf("percent = %v, want %v", got, c.wantPercent)
			}
			if _, ok := score["before"]; ok != c.wantBefore {
				t.Errorf("before present = %v, want %v", ok, c.wantBefore)
			}
			fs := doc["findings"].([]any)
			if len(fs) != c.findings {
				t.Fatalf("findings = %d, want %d", len(fs), c.findings)
			}
			if c.findings > 0 && fs[0].(map[string]any)["severity"] != "critical" {
				t.Errorf("severity must be a word, ranked worst first: %v", fs[0])
			}
			for _, key := range []string{"checks", "not_checked", "summary", "project", "generated_at"} {
				if _, ok := doc[key]; !ok {
					t.Errorf("missing key %q", key)
				}
			}
		})
	}
}

// TestRemedy: an agent reading the JSON must find "remedy" exactly on the findings that have one.
func TestRemedy(t *testing.T) {
	var doc struct {
		Findings []map[string]json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal([]byte(render(t, fixtures()["full"], "json", false)), &doc); err != nil {
		t.Fatal(err)
	}
	with := 0
	for _, f := range doc.Findings {
		raw, ok := f["remedy"]
		if !ok {
			continue
		}
		with++
		var r engine.Remedy
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		want := engine.Remedy{Kind: "upgrade", Ecosystem: "npm", Package: "lodash", From: "4.17.20", To: "4.17.21"}
		if r != want {
			t.Errorf("remedy = %+v, want %+v", r, want)
		}
	}
	if with != 1 || len(doc.Findings) != 3 {
		t.Fatalf("%d of %d findings carry remedy, want 1 of 3 (key absent, not null, elsewhere)", with, len(doc.Findings))
	}

	out := render(t, fixtures()["full"], "terminal", false)
	want := "Auto-fix: shipwise fix --finding 'osv|GHSA-x|package-lock.json'  (upgrade lodash 4.17.20 → 4.17.21)"
	if !strings.Contains(out, want) {
		t.Errorf("terminal missing %q:\n%s", want, out)
	}
	if n := strings.Count(out, "Auto-fix:"); n != 1 {
		t.Errorf("Auto-fix lines = %d, want 1 (only findings with a remedy)", n)
	}
}

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"osv|a|b@1": `'osv|a|b@1'`,
		"it's":      `'it'\''s'`,
		"$(rm -rf)": `'$(rm -rf)'`,
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
}
