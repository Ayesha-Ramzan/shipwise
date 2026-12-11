package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// compareFixture is one project scanned twice. Between the scans: the lodash upgrade was applied
// with proof, the AWS key was removed by hand, the SQL finding is still open, a new XSS finding
// appeared, and one old finding came from a tool ("zap") that did not run the second time.
func compareFixture() (before, after Report) {
	proj := engine.Project{Root: "/work/shop", Languages: []string{"javascript"}, Frameworks: []string{"express"}}
	at := func(file string, line int) engine.Location { return engine.Location{File: file, Line: line} }
	sqli := engine.Finding{ID: "semgrep|sqli|src/db.js:12", Tool: "semgrep", RuleID: "sqli", Title: "SQL query built from user input",
		Risk: "An attacker can read or change any row.", Solution: "Use a parameterized query.", Severity: engine.SeverityCritical,
		Category: engine.CategorySecurity, Location: at("src/db.js", 12)}
	aws := engine.Finding{ID: "gitleaks|aws-key|.env:3", Tool: "gitleaks", RuleID: "aws-key", Title: "AWS access key committed",
		Risk: "Anyone with the repo can use the key.", Solution: "Revoke the key.", Severity: engine.SeverityHigh,
		Category: engine.CategorySecret, Location: at(".env", 3)}
	dep := engine.Finding{ID: "osv|GHSA-x|package-lock.json", Tool: "osv-scanner", RuleID: "GHSA-x", Title: "lodash 4.17.20 has a known prototype pollution bug",
		Risk: "Crafted input can change object behavior.", Solution: "Upgrade lodash.", Severity: engine.SeverityMedium,
		Category: engine.CategoryDependency, Location: at("package-lock.json", 0),
		Remedy: &engine.Remedy{Kind: engine.RemedyUpgrade, Ecosystem: "npm", Package: "lodash", From: "4.17.20", To: "4.17.21"}}
	zap := engine.Finding{ID: "zap|xframe|/", Tool: "zap", RuleID: "xframe", Title: "Missing anti-framing header",
		Severity: engine.SeverityLow, Category: engine.CategoryConfig, Location: at("server.js", 4)}
	xss := engine.Finding{ID: "semgrep|xss|src/view.js:7", Tool: "semgrep", RuleID: "xss", Title: "User input written into the page",
		Risk: "A visitor's browser can run attacker script.", Solution: "Escape the value before output.", Severity: engine.SeverityHigh,
		Category: engine.CategorySecurity, Location: at("src/view.js", 7)}

	lodashDiff := "--- a/package.json\n+++ b/package.json\n@@ -5,1 +5,1 @@\n-    \"lodash\": \"4.17.20\"\n+    \"lodash\": \"4.17.21\"\n"
	cats := func(c ...engine.Category) []engine.Category { return c }

	beforeRes := []engine.Result{
		{Tool: "semgrep", Status: engine.StatusFail, Findings: []engine.Finding{sqli}, Categories: cats(engine.CategorySecurity)},
		{Tool: "gitleaks", Status: engine.StatusFail, Findings: []engine.Finding{aws}, Categories: cats(engine.CategorySecret)},
		{Tool: "osv-scanner", Status: engine.StatusFail, Findings: []engine.Finding{dep}, Categories: cats(engine.CategoryDependency)},
		{Tool: "zap", Status: engine.StatusFail, Findings: []engine.Finding{zap}, Categories: cats(engine.CategoryConfig)},
		{Tool: "ruff", Status: engine.StatusNotChecked, Reason: "ruff not installed", Categories: cats(engine.CategoryBug)},
	}
	afterRes := []engine.Result{
		{Tool: "semgrep", Status: engine.StatusFail, Findings: []engine.Finding{sqli, xss}, Categories: cats(engine.CategorySecurity)},
		{Tool: "gitleaks", Status: engine.StatusPass, Categories: cats(engine.CategorySecret)},
		{Tool: "osv-scanner", Status: engine.StatusPass, Categories: cats(engine.CategoryDependency)},
		{Tool: "ruff", Status: engine.StatusNotChecked, Reason: "ruff not installed", Categories: cats(engine.CategoryBug)},
	}
	bo := Options{Now: fixedNow, Fixes: map[string]Fix{
		dep.ID:  {Status: FixApplied, Diff: lodashDiff, Note: "upgrade proven in a temporary copy"},
		sqli.ID: {Status: FixSuggested, Diff: sqliDiff},
	}}
	ao := Options{Now: fixedNow, Fixes: map[string]Fix{sqli.ID: {Status: FixSuggested, Diff: sqliDiff}}}
	before = Build(proj, beforeRes, engine.Score(beforeRes), bo)
	after = Build(proj, afterRes, engine.Score(afterRes), ao)
	return before, after
}

func TestCompareGolden(t *testing.T) {
	before, after := compareFixture()
	d := Compare(before, after)
	for ext, write := range map[string]func(*bytes.Buffer) error{
		".txt":  func(b *bytes.Buffer) error { return WriteCompareTerminal(b, d, Options{}) },
		".html": func(b *bytes.Buffer) error { return WriteCompareHTML(b, d, Options{}) },
	} {
		var buf bytes.Buffer
		if err := write(&buf); err != nil {
			t.Fatal(err)
		}
		checkGolden(t, "compare"+ext, buf.String())
		lower := strings.ToLower(buf.String())
		for _, banned := range []string{"secure", "safe", "100%"} {
			if strings.Contains(lower, banned) {
				t.Errorf("compare%s contains %q", ext, banned)
			}
		}
	}
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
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
}

func ids(fs []Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}

func TestCompare(t *testing.T) {
	before, after := compareFixture()
	d := Compare(before, after)

	cases := []struct {
		name string
		got  []Finding
		want []string
	}{
		{"fixed: gone and its tool ran again", d.Fixed, []string{"osv|GHSA-x|package-lock.json", "gitleaks|aws-key|.env:3"}},
		{"not confirmed: gone but its tool did not run again", d.NotConfirmed, []string{"zap|xframe|/"}},
		{"still open", d.StillOpen, []string{"semgrep|sqli|src/db.js:12"}},
		{"new", d.New, []string{"semgrep|xss|src/view.js:7"}},
		{"manual: open findings without any fix", d.Manual, []string{"semgrep|xss|src/view.js:7"}},
	}
	for _, c := range cases {
		got := ids(c.got)
		slices.Sort(got)
		want := slices.Clone(c.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", c.name, got, want)
		}
	}

	if d.Score.Before == nil || d.Score.Before.Total != 5 || d.Score.Overall.Total != 4 {
		t.Errorf("score before/after totals = %+v / %+v", d.Score.Before, d.Score.Overall)
	}
	// The config area only existed before: after-side it has no percent, never a fake 0 or 100.
	for _, c := range d.Score.Categories {
		if c.Category == engine.CategoryConfig && (c.Before == nil || c.Percent != nil) {
			t.Errorf("config area = %+v, want a before tally and no after percent", c)
		}
	}
	if len(d.NotChecked) != 1 || d.NotChecked[0].Tool != "ruff" {
		t.Errorf("not checked = %v, want ruff, listed in the after scan", d.NotChecked)
	}
	for _, f := range d.Fixed {
		if f.ID == "osv|GHSA-x|package-lock.json" && (f.Fix.Status != FixApplied || f.Fix.Diff == "") {
			t.Errorf("fixed finding lost its fix status/diff: %+v", f.Fix)
		}
	}
}

func TestCompareNoChange(t *testing.T) {
	_, after := compareFixture()
	d := Compare(after, after)
	if len(d.Fixed)+len(d.New)+len(d.NotConfirmed) != 0 || len(d.StillOpen) != 2 {
		t.Errorf("same scan twice: fixed=%d new=%d notconfirmed=%d open=%d", len(d.Fixed), len(d.New), len(d.NotConfirmed), len(d.StillOpen))
	}
}

func TestCompareTerminalSections(t *testing.T) {
	before, after := compareFixture()
	var buf bytes.Buffer
	if err := WriteCompareTerminal(&buf, Compare(before, after), Options{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// The only remedy in the fixture is on a finding that is already fixed: offering `fix` again
	// would invite running it twice.
	if strings.Contains(out, "Auto-fix:") {
		t.Error("compare report offers an auto-fix command for a finding that is already fixed")
	}
	for _, want := range []string{
		"Before", "After", "Fixed (2)", "Still open (1)", "New (1)", "Not confirmed (1)", "Manual items (1)",
		"applied — build, tests and re-scan passed", "resolved by a manual change",
		"-    \"lodash\": \"4.17.20\"", "Not checked (1)", "- ruff: ruff not installed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("compare terminal missing %q", want)
		}
	}
}

func TestFixStatusNeverOverclaims(t *testing.T) {
	remedy := &engine.Remedy{Kind: engine.RemedyUpgrade, Package: "p"}
	cases := []struct {
		name  string
		f     engine.Finding
		fixes map[string]Fix
		want  FixStatus
	}{
		{"no info, no remedy", engine.Finding{ID: "a"}, nil, FixManual},
		{"no info, remedy", engine.Finding{ID: "a", Remedy: remedy}, nil, FixSuggested},
		{"unknown status", engine.Finding{ID: "a"}, map[string]Fix{"a": {Status: "fixed!"}}, FixManual},
		{"empty status with a diff", engine.Finding{ID: "a", Remedy: remedy}, map[string]Fix{"a": {Diff: "x"}}, FixSuggested},
		{"proven fix is kept", engine.Finding{ID: "a"}, map[string]Fix{"a": {Status: FixApplied}}, FixApplied},
	}
	for _, c := range cases {
		if got := fixFor(c.f, c.fixes).Status; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestRankSurvivesJSON: a Report read back from JSON (a saved "before" scan) must still group by
// severity, so the severity word is the source of truth, not a hidden field.
func TestRankSurvivesJSON(t *testing.T) {
	before, _ := compareFixture()
	data, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	for i, f := range back.Findings {
		if f.rank() != before.Findings[i].rank() {
			t.Errorf("finding %s rank %v after round trip, want %v", f.ID, f.rank(), before.Findings[i].rank())
		}
	}
}

// hostile puts markup into every field a scanner controls.
func hostile() fixture {
	x := "<script>alert(1)</script>"
	f := engine.Finding{ID: "t|r|" + x, Tool: x, RuleID: x, Title: x, Risk: x, Solution: x, Severity: engine.SeverityHigh,
		Category: engine.CategorySecurity, Location: engine.Location{File: x + ".js", Line: 1},
		Remedy: &engine.Remedy{Kind: engine.RemedyUpgrade, Package: x, From: x, To: x}}
	return fixture{
		project: engine.Project{Root: "/work/" + x, Languages: []string{x}, Frameworks: []string{x}},
		results: []engine.Result{
			{Tool: x, Status: engine.StatusFail, Findings: []engine.Finding{f}},
			{Tool: x, Status: engine.StatusNotChecked, Reason: x},
		},
		fixes: map[string]Fix{f.ID: {Status: FixSuggested, Diff: "+" + x + "\n", Note: x}},
	}
}

func TestHTMLEscapesEveryField(t *testing.T) {
	check := func(name, out string) {
		t.Helper()
		// The page's own CSP/style element is the only markup that may mention "script": the policy
		// string default-src. Everything from a scanner must be escaped.
		if strings.Contains(out, "<script") {
			t.Errorf("%s: raw <script> in output", name)
		}
		if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Errorf("%s: escaped form missing", name)
		}
	}
	check("scan", render(t, hostile(), "html", false))

	h := hostile()
	card := engine.Score(h.results)
	rep := Build(h.project, h.results, card, Options{Now: fixedNow, Fixes: h.fixes})
	var buf bytes.Buffer
	if err := WriteCompareHTML(&buf, Compare(rep, rep), Options{}); err != nil {
		t.Fatal(err)
	}
	check("compare", buf.String())
}

func TestHTMLSelfContained(t *testing.T) {
	_, after := compareFixture()
	pages := map[string]string{
		"scan": render(t, fixtures()["full"], "html", false),
		"compare": func() string {
			var b bytes.Buffer
			_ = WriteCompareHTML(&b, Compare(after, after), Options{})
			return b.String()
		}(),
	}
	// Nothing may be fetched: no script, no link/img/iframe, no url(), no @import, no http(s).
	banned := regexp.MustCompile(`(?i)<script|<link|<img|<iframe|<object|<embed|<form|\ssrc=|\shref=|url\(|@import|@font-face|https?:|//cdn`)
	for name, out := range pages {
		if m := banned.FindString(out); m != "" {
			t.Errorf("%s page is not self-contained: found %q", name, m)
		}
		if !strings.HasPrefix(out, "<!DOCTYPE html>") || !strings.Contains(out, `<meta charset="utf-8">`) {
			t.Errorf("%s page: missing doctype or charset", name)
		}
		// Readable without JS: the facts are in the markup, not injected later.
		for _, want := range []string{"Score — known checks passing", "<progress", "Not checked ("} {
			if !strings.Contains(out, want) {
				t.Errorf("%s page missing %q", name, want)
			}
		}
		// The CSP must pin the exact style element, so the policy never needs 'unsafe-inline'.
		m := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("%s page: no style element", name)
		}
		sum := sha256.Sum256([]byte(m[1]))
		hash := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
		// html/template escapes quotes and "+" in the attribute; a browser decodes them before parsing.
		meta := regexp.MustCompile(`Content-Security-Policy" content="([^"]*)"`).FindStringSubmatch(out)
		if meta == nil {
			t.Fatalf("%s page: no CSP meta", name)
		}
		if policy := html.UnescapeString(meta[1]); policy != "default-src 'none'; style-src '"+hash+"'" {
			t.Errorf("%s page: CSP does not match the inline style (want %s)", name, hash)
		}
	}
}

func TestHTMLEmptyScanIsHonest(t *testing.T) {
	out := render(t, fixtures()["empty"], "html", false)
	for _, want := range []string{"not available — no check ran", "no check ran, so this means nothing", "everything — no check ran"} {
		if !strings.Contains(out, want) {
			t.Errorf("empty scan page missing %q", want)
		}
	}
}

// --- SARIF -----------------------------------------------------------------------------------

// validateSARIF checks the parts of the SARIF 2.1.0 schema that Shipwise writes: required
// properties, enums and the cross references between results and rules. (The full JSON schema is
// not vendored, to keep the build offline and dependency-free.)
func validateSARIF(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var log map[string]any
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	obj := func(where string, v any) map[string]any {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("%s: want object, got %T", where, v)
		}
		return m
	}
	arr := func(where string, v any) []any {
		a, ok := v.([]any)
		if !ok {
			t.Fatalf("%s: want array, got %T", where, v)
		}
		return a
	}
	if log["version"] != "2.1.0" {
		t.Errorf("version = %v", log["version"])
	}
	if s, _ := log["$schema"].(string); !strings.Contains(s, "sarif-2.1.0") {
		t.Errorf("$schema = %v", log["$schema"])
	}
	runs := arr("runs", log["runs"])
	if len(runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(runs))
	}
	run := obj("run", runs[0])
	driver := obj("tool.driver", obj("tool", run["tool"])["driver"])
	if n, _ := driver["name"].(string); n == "" {
		t.Error("tool.driver.name is required")
	}
	rules := arr("rules", driver["rules"])
	ruleIDs := map[string]bool{}
	for i, r := range rules {
		rule := obj(fmt.Sprintf("rules[%d]", i), r)
		id, _ := rule["id"].(string)
		if id == "" || ruleIDs[id] {
			t.Errorf("rules[%d].id %q is empty or duplicated", i, id)
		}
		ruleIDs[id] = true
		if c, ok := rule["defaultConfiguration"]; ok {
			if lv := obj("defaultConfiguration", c)["level"]; !slices.Contains([]any{"none", "note", "warning", "error"}, lv) {
				t.Errorf("rules[%d] level %v", i, lv)
			}
		}
		if sd, ok := rule["shortDescription"]; ok {
			if txt, _ := obj("shortDescription", sd)["text"].(string); txt == "" {
				t.Errorf("rules[%d].shortDescription.text is required when present", i)
			}
		}
	}
	for i, r := range arr("results", run["results"]) {
		res := obj(fmt.Sprintf("results[%d]", i), r)
		if txt, _ := obj("message", res["message"])["text"].(string); txt == "" {
			t.Errorf("results[%d].message.text is required", i)
		}
		id, _ := res["ruleId"].(string)
		idx, ok := res["ruleIndex"].(float64)
		if !ruleIDs[id] || !ok || int(idx) >= len(rules) || obj("rule", rules[int(idx)])["id"] != id {
			t.Errorf("results[%d]: ruleId %q / ruleIndex %v do not point at the same rule", i, id, res["ruleIndex"])
		}
		if lv := res["level"]; !slices.Contains([]any{"none", "note", "warning", "error"}, lv) {
			t.Errorf("results[%d].level = %v", i, lv)
		}
		for _, l := range func() []any {
			if v, ok := res["locations"]; ok {
				return arr("locations", v)
			}
			return nil
		}() {
			phys := obj("physicalLocation", obj("location", l)["physicalLocation"])
			if u, _ := obj("artifactLocation", phys["artifactLocation"])["uri"].(string); u == "" || strings.HasPrefix(u, "/") {
				t.Errorf("results[%d]: uri %q must be a non-empty relative reference or file URI", i, u)
			}
			if reg, ok := phys["region"]; ok {
				if line, _ := obj("region", reg)["startLine"].(float64); line < 1 {
					t.Errorf("results[%d]: region.startLine %v must be >= 1", i, line)
				}
			}
		}
	}
	for i, inv := range arr("invocations", run["invocations"]) {
		if _, ok := obj(fmt.Sprintf("invocations[%d]", i), inv)["executionSuccessful"].(bool); !ok {
			t.Errorf("invocations[%d].executionSuccessful is required", i)
		}
	}
	return log
}

func TestSARIF(t *testing.T) {
	for name, f := range fixtures() {
		validateSARIF(t, []byte(render(t, f, "sarif", false)))
		_ = name
	}

	log := validateSARIF(t, []byte(render(t, fixtures()["full"], "sarif", false)))
	run := log["runs"].([]any)[0].(map[string]any)
	results := run["results"].([]any)
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3 (deduped)", len(results))
	}
	levels := map[string]string{}
	for _, r := range results {
		m := r.(map[string]any)
		levels[m["ruleId"].(string)] = m["level"].(string)
	}
	want := map[string]string{"semgrep/sqli": "error", "gitleaks/aws-key": "error", "osv-scanner/GHSA-x": "warning"}
	for k, v := range want {
		if levels[k] != v {
			t.Errorf("level of %s = %q, want %q (all: %v)", k, levels[k], v, levels)
		}
	}
	// A check that did not run must be visible in SARIF, never silently absent.
	notes := run["invocations"].([]any)[0].(map[string]any)["toolExecutionNotifications"].([]any)
	if len(notes) != 1 || !strings.Contains(notes[0].(map[string]any)["message"].(map[string]any)["text"].(string), "not checked: ruff") {
		t.Errorf("notifications = %v, want one 'not checked: ruff…'", notes)
	}
	if v := run["tool"].(map[string]any)["driver"].(map[string]any)["version"]; v != "test" {
		t.Errorf("driver.version = %v, want test", v)
	}
}

func TestSARIFLocations(t *testing.T) {
	cases := []struct {
		name    string
		loc     engine.Location
		root    string
		wantURI string
		hasLoc  bool
		hasLine bool
	}{
		{"relative with line", engine.Location{File: "src/a.js", Line: 3, Column: 2}, "/p", "src/a.js", true, true},
		{"no line, no region", engine.Location{File: "package-lock.json"}, "/p", "package-lock.json", true, false},
		{"no file, no location", engine.Location{}, "/p", "", false, false},
		{"absolute inside the project becomes relative", engine.Location{File: "/p/src/a.js", Line: 1}, "/p", "src/a.js", true, true},
		{"absolute outside stays a file uri", engine.Location{File: "/etc/x", Line: 1}, "/p", "file:///etc/x", true, true},
	}
	for _, c := range cases {
		loc, ok := sarifLocationFor(c.loc, c.root)
		if ok != c.hasLoc {
			t.Errorf("%s: has location = %v", c.name, ok)
			continue
		}
		if !ok {
			continue
		}
		if loc.PhysicalLocation.ArtifactLocation.URI != c.wantURI {
			t.Errorf("%s: uri = %q, want %q", c.name, loc.PhysicalLocation.ArtifactLocation.URI, c.wantURI)
		}
		if (loc.PhysicalLocation.Region != nil) != c.hasLine {
			t.Errorf("%s: region present = %v", c.name, loc.PhysicalLocation.Region != nil)
		}
	}
}

// TestSARIFDoesNotMergeRules: two tools may use the same rule name; they are different rules.
func TestSARIFDoesNotMergeRules(t *testing.T) {
	// Different files: the same rule at the same place would be one finding (engine.Dedupe).
	mk := func(tool string) engine.Finding {
		return engine.Finding{ID: tool + "|r|" + tool + ".js:1", Tool: tool, RuleID: "r", Title: "t", Severity: engine.SeverityLow,
			Category: engine.CategoryBug, Location: engine.Location{File: tool + ".js", Line: 1}}
	}
	res := []engine.Result{
		{Tool: "a", Status: engine.StatusFail, Findings: []engine.Finding{mk("a")}},
		{Tool: "b", Status: engine.StatusFail, Findings: []engine.Finding{mk("b")}},
	}
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, engine.Project{Root: "/p"}, res, engine.Score(res), Options{}); err != nil {
		t.Fatal(err)
	}
	log := validateSARIF(t, buf.Bytes())
	rules := log["runs"].([]any)[0].(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)["rules"].([]any)
	if len(rules) != 2 {
		t.Errorf("rules = %d, want 2 (a/r and b/r)", len(rules))
	}
}
