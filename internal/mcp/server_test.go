package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

// fake is a scanner with a fixed result. With block set it waits for ctx and reports what it saw.
type fake struct {
	name    string
	res     engine.Result
	block   bool
	stopped chan error
}

func (f *fake) Name() string                { return f.name }
func (f *fake) Applies(engine.Project) bool { return true }
func (f *fake) Scan(ctx context.Context, _ engine.Project) engine.Result {
	if f.block {
		<-ctx.Done()
		if f.stopped != nil {
			f.stopped <- ctx.Err()
		}
		return engine.Result{Tool: f.name, Status: engine.StatusNotChecked, Reason: "stopped: " + ctx.Err().Error()}
	}
	r := f.res
	r.Tool = f.name
	return r
}

// project writes a small JS project with a file whose line 10 holds the "secret".
func project(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var src strings.Builder
	for i := 1; i <= 20; i++ {
		fmt.Fprintf(&src, "line %d\n", i)
	}
	write(t, filepath.Join(dir, "package.json"), `{"dependencies":{"express":"4.0.0"}}`)
	write(t, filepath.Join(dir, "app.js"), src.String())
	return dir
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

var secret = engine.Finding{
	ID: "gitleaks:aws:app.js:10", Tool: "gitleaks", RuleID: "aws-access-token", Title: "AWS key in source",
	Risk: "anyone with the code can use the key", Solution: "rotate it and load it from the environment",
	Severity: engine.SeverityCritical, Category: engine.CategorySecret,
	Location: engine.Location{File: "app.js", Line: 10}, OWASP: []string{"A07:2021"},
}

// standard is gitleaks failing with one secret, osv passing, semgrep not run.
func standard() []engine.Scanner {
	return []engine.Scanner{
		&fake{name: "gitleaks", res: engine.Result{Status: engine.StatusFail, Findings: []engine.Finding{secret}, Categories: []engine.Category{engine.CategorySecret}}},
		&fake{name: "osv-scanner", res: engine.Result{Status: engine.StatusPass, Categories: []engine.Category{engine.CategoryDependency}}},
		&fake{name: "semgrep", res: engine.Result{Status: engine.StatusNotChecked, Reason: "semgrep not installed", Categories: []engine.Category{engine.CategorySecurity}}},
	}
}

func connect(t *testing.T, cfg Config) *sdk.ClientSession {
	t.Helper()
	return connectWithOptions(t, cfg, &sdk.ClientOptions{
		ElicitationHandler: func(_ context.Context, _ *sdk.ElicitRequest) (*sdk.ElicitResult, error) {
			return &sdk.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}, nil
		},
	})
}

func connectWithOptions(t *testing.T, cfg Config, opts *sdk.ClientOptions, sessionOpts ...*sdk.ClientSessionOptions) *sdk.ClientSession {
	t.Helper()
	ctx := context.Background()
	st, ct := sdk.NewInMemoryTransports()
	ss, err := New(cfg).Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	var protocol *sdk.ClientSessionOptions
	if len(sessionOpts) > 0 {
		protocol = sessionOpts[0]
	}
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "0"}, opts).Connect(ctx, ct, protocol)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close(); ss.Wait() })
	return cs
}

func config(t *testing.T, scanners []engine.Scanner, dirs ...string) Config {
	t.Helper()
	roots, err := NewRoots(dirs)
	if err != nil {
		t.Fatal(err)
	}
	return Config{Roots: roots, Scanners: scanners, Version: "test", Timeout: 5 * time.Second}
}

// call invokes a tool and decodes its structured result into out. It returns the tool error
// text, or "" on success.
func call(t *testing.T, cs *sdk.ClientSession, tool string, args map[string]any, out any) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return err.Error() // protocol error, e.g. input that fails the schema
	}
	if res.IsError {
		var msg strings.Builder
		for _, c := range res.Content {
			if tc, ok := c.(*sdk.TextContent); ok {
				msg.WriteString(tc.Text)
			}
		}
		if msg.Len() == 0 {
			return "tool error without text"
		}
		return msg.String()
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("%s: decoding %s: %v", tool, raw, err)
	}
	return ""
}

func TestToolsList(t *testing.T) {
	cs := connect(t, config(t, standard(), project(t)))
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
		// verify_fix writes (temporarily); TestVerifyFixAnnotations checks it is marked destructive.
		if tool.Name != "verify_fix" && (tool.Annotations == nil || !tool.Annotations.ReadOnlyHint) {
			t.Errorf("%s is not annotated read-only", tool.Name)
		}
		if tool.InputSchema == nil || tool.OutputSchema == nil {
			t.Errorf("%s lacks an input or output schema", tool.Name)
		}
		if strings.Contains(strings.ToLower(tool.Description), "100%") {
			t.Errorf("%s description claims 100%%", tool.Name)
		}
		if !strings.Contains(strings.ToLower(tool.Description), "not_checked is not a pass") &&
			!strings.Contains(tool.Description, "not_checked by scan are not a pass") {
			t.Errorf("%s description must say not_checked is not a pass", tool.Name)
		}
	}
	slices.Sort(names)
	if want := []string{"detect_stack", "explain_finding", "guard_config", "guard_package", "guard_server", "scan", "security_checklist", "verify_fix"}; !slices.Equal(names, want) {
		t.Fatalf("tools = %v, want %v", names, want)
	}
}

func TestDetectStack(t *testing.T) {
	dir := project(t)
	cs := connect(t, config(t, standard(), dir))
	var p engine.Project
	if msg := call(t, cs, "detect_stack", map[string]any{}, &p); msg != "" {
		t.Fatal(msg)
	}
	if !slices.Contains(p.Languages, "javascript") || !slices.Contains(p.Frameworks, "express") {
		t.Fatalf("project = %+v", p)
	}
	real, _ := filepath.EvalSymlinks(dir)
	if p.Root != real {
		t.Fatalf("root = %q, want %q", p.Root, real)
	}
}

func TestScan(t *testing.T) {
	cs := connect(t, config(t, standard(), project(t)))
	var sum ScanSummary
	if msg := call(t, cs, "scan", map[string]any{"path": "."}, &sum); msg != "" {
		t.Fatal(msg)
	}
	if sum.SchemaVersion != report.SchemaVersion || len(sum.FindingIDs) != 1 || sum.FindingIDs[0] != secret.ID {
		t.Fatalf("summary = %+v", sum)
	}
	if sum.Summary != (report.Summary{Ran: 2, Pass: 1, Fail: 1, NotChecked: 1, Findings: 1}) {
		t.Fatalf("summary counts = %+v", sum.Summary)
	}
	if len(sum.NotChecked) != 1 || sum.NotChecked[0].Tool != "semgrep" || sum.NotChecked[0].Reason == "" {
		t.Fatalf("not_checked = %+v", sum.NotChecked)
	}
	if sum.Score.Overall.Percent == nil || *sum.Score.Overall.Percent != 33 {
		t.Fatalf("overall = %+v (not_checked must stay in the denominator)", sum.Score.Overall)
	}
	if len(sum.RootCauses) != 1 {
		t.Fatalf("root_causes = %+v", sum.RootCauses)
	}
	rc := sum.RootCauses[0]
	if rc.Tool != "gitleaks" || rc.RuleID != "aws-access-token" || rc.Count != 1 || rc.Severity != "critical" ||
		rc.Category != engine.CategorySecret || rc.FindingID != secret.ID || rc.Title != secret.Title {
		t.Fatalf("root cause = %+v", rc)
	}
	// Full detail per finding id comes from explain_finding using the cached full report.
	var ex Explanation
	if msg := call(t, cs, "explain_finding", map[string]any{"finding_id": sum.FindingIDs[0]}, &ex); msg != "" {
		t.Fatal(msg)
	}
	if ex.Finding.ID != secret.ID || ex.Finding.Risk != secret.Risk || ex.Finding.Solution != secret.Solution || ex.Finding.Location != secret.Location {
		t.Fatalf("explanation = %+v", ex)
	}
}

func TestScanCategories(t *testing.T) {
	cs := connect(t, config(t, standard(), project(t)))
	cases := []struct {
		cats       []string
		summary    report.Summary
		rootCauses int
		err        string
	}{
		{cats: []string{"dependency"}, summary: report.Summary{Ran: 1, Pass: 1}},
		{cats: []string{"Secret", "dependency"}, summary: report.Summary{Ran: 2, Pass: 1, Fail: 1, Findings: 1}, rootCauses: 1},
		// A check that did not run stays not_checked after filtering.
		{cats: []string{"security"}, summary: report.Summary{NotChecked: 1}},
		{cats: []string{"bug"}, summary: report.Summary{}},
		{cats: []string{"vibes"}, err: `unknown category "vibes"`},
	}
	for _, c := range cases {
		var sum ScanSummary
		msg := call(t, cs, "scan", map[string]any{"categories": c.cats}, &sum)
		if c.err != "" {
			if !strings.Contains(msg, c.err) {
				t.Errorf("%v: error %q, want %q", c.cats, msg, c.err)
			}
			continue
		}
		if msg != "" {
			t.Fatalf("%v: %s", c.cats, msg)
		}
		if sum.Summary != c.summary || len(sum.RootCauses) != c.rootCauses {
			t.Errorf("%v: summary %+v root_causes %d, want %+v and %d", c.cats, sum.Summary, len(sum.RootCauses), c.summary, c.rootCauses)
		}
		if c.cats[0] == "security" && (len(sum.NotChecked) != 1 || sum.NotChecked[0].Tool != "semgrep") {
			t.Errorf("%v: not_checked = %+v", c.cats, sum.NotChecked)
		}
		for _, cat := range sum.Score.Categories {
			if !slices.ContainsFunc(c.cats, func(s string) bool { return strings.EqualFold(s, string(cat.Category)) }) {
				t.Errorf("%v: score lists area %s", c.cats, cat.Category)
			}
		}
	}
}

func TestFilterResults(t *testing.T) {
	bug := engine.Finding{ID: "b", Category: engine.CategoryBug}
	sec := engine.Finding{ID: "s", Category: engine.CategorySecurity}
	in := []engine.Result{
		{Tool: "mixed", Status: engine.StatusFail, Findings: []engine.Finding{bug, sec}, Categories: []engine.Category{engine.CategoryBug, engine.CategorySecurity}},
		{Tool: "bugonly", Status: engine.StatusFail, Findings: []engine.Finding{bug}, Categories: []engine.Category{engine.CategoryBug, engine.CategorySecurity}},
		{Tool: "skipped", Status: engine.StatusNotChecked, Categories: []engine.Category{engine.CategorySecurity}},
	}
	out := filterResults(in, []engine.Category{engine.CategorySecurity})
	want := map[string]engine.CheckStatus{"mixed": engine.StatusFail, "bugonly": engine.StatusPass, "skipped": engine.StatusNotChecked}
	if len(out) != 3 {
		t.Fatalf("out = %+v", out)
	}
	for _, r := range out {
		if r.Status != want[r.Tool] || slices.Contains(r.Categories, engine.CategoryBug) || slices.ContainsFunc(r.Findings, func(f engine.Finding) bool { return f.Category == engine.CategoryBug }) {
			t.Errorf("%s: %+v", r.Tool, r)
		}
	}
	if len(in[0].Findings) != 2 {
		t.Fatal("filterResults changed its input")
	}
}

func TestSecurityChecklist(t *testing.T) {
	cs := connect(t, config(t, standard(), project(t)))
	var cl Checklist
	if msg := call(t, cs, "security_checklist", map[string]any{}, &cl); msg != "" {
		t.Fatal(msg)
	}
	if len(cl.Items) != 10 || cl.Summary.Total() != 10 {
		t.Fatalf("items = %d, summary %+v", len(cl.Items), cl.Summary)
	}
	want := map[string]engine.CheckStatus{
		"A07:2021": engine.StatusFail,       // gitleaks finding
		"A06:2021": engine.StatusPass,       // osv-scanner ran clean
		"A03:2021": engine.StatusNotChecked, // semgrep did not run
		"A01:2021": engine.StatusNotChecked, // nothing covers it
	}
	for _, it := range cl.Items {
		if w, ok := want[it.ID]; ok && it.Status != w {
			t.Errorf("%s = %s, want %s", it.ID, it.Status, w)
		}
		if it.Status == engine.StatusNotChecked && it.Reason == "" {
			t.Errorf("%s not_checked without a reason", it.ID)
		}
		if it.ID == "A07:2021" && !slices.Equal(it.Findings, []string{secret.ID}) {
			t.Errorf("A07 findings = %v", it.Findings)
		}
	}
	if cl.Summary != (engine.Tally{Pass: 1, Fail: 1, NotChecked: 8}) {
		t.Errorf("summary = %+v", cl.Summary)
	}
}

func TestChecklistIgnoresOtherEditions(t *testing.T) {
	f := report.Finding{ID: "x", OWASP: []string{"A03:2017"}}
	cl := buildChecklist(report.Report{Findings: []report.Finding{f}})
	for _, it := range cl.Items {
		if it.Status != engine.StatusNotChecked {
			t.Errorf("%s = %s from a 2017 tag", it.ID, it.Status)
		}
	}
}

func TestExplainFinding(t *testing.T) {
	dir := project(t)
	outside := t.TempDir()
	write(t, filepath.Join(outside, "secret.txt"), "do not read\n")
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(dir, "link.js")); err != nil {
		t.Fatal(err)
	}
	escape := secret
	escape.ID, escape.Location = "escape", engine.Location{File: "../" + filepath.Base(outside) + "/secret.txt", Line: 1}
	viaLink := secret
	viaLink.ID, viaLink.Location = "link", engine.Location{File: "link.js", Line: 1}
	wholeFile := secret
	wholeFile.ID, wholeFile.Location = "whole", engine.Location{File: "package.json"}
	scanners := []engine.Scanner{&fake{name: "gitleaks", res: engine.Result{Status: engine.StatusFail,
		Findings: []engine.Finding{secret, escape, viaLink, wholeFile}}}}
	cs := connect(t, config(t, scanners, dir))

	var ex Explanation
	if msg := call(t, cs, "explain_finding", map[string]any{"finding_id": secret.ID}, &ex); msg != "" {
		t.Fatal(msg)
	}
	if ex.Finding.Risk == "" || ex.Finding.Solution == "" || len(ex.Excerpt) != 0 ||
		!strings.Contains(ex.ExcerptNote, "secret finding") {
		t.Fatalf("explanation = %+v", ex)
	}

	for _, id := range []string{"escape", "link", "whole"} {
		ex = Explanation{}
		if msg := call(t, cs, "explain_finding", map[string]any{"finding_id": id}, &ex); msg != "" {
			t.Fatal(msg)
		}
		if len(ex.Excerpt) != 0 || ex.ExcerptNote == "" {
			t.Errorf("%s: excerpt %+v note %q", id, ex.Excerpt, ex.ExcerptNote)
		}
	}

	if msg := call(t, cs, "explain_finding", map[string]any{"finding_id": "nope"}, &ex); !strings.Contains(msg, `no finding with id "nope"`) {
		t.Errorf("unknown id: %q", msg)
	}
	if msg := call(t, cs, "explain_finding", map[string]any{}, &ex); msg == "" {
		t.Error("missing finding_id accepted")
	}
}

func TestExcerptEdges(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "short.js"), "a\nb\n")
	write(t, filepath.Join(dir, "long.js"), strings.Repeat("é", 1000)+"\n")
	if lines, note := excerpt(dir, "short.js", 2); len(lines) != 2 || lines[0].Number != 1 || note != "" {
		t.Errorf("near start: %+v %q", lines, note)
	}
	if lines, note := excerpt(dir, "short.js", 50); len(lines) != 0 || note == "" {
		t.Errorf("past end: %+v %q", lines, note)
	}
	if lines, _ := excerpt(dir, "long.js", 1); len(lines) != 1 || len(lines[0].Text) > maxLineBytes+5 || !strings.HasSuffix(lines[0].Text, "…") {
		t.Errorf("long line: %d bytes", len(lines[0].Text))
	}
}

func TestPathGuard(t *testing.T) {
	dir := project(t)
	outside := project(t)
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	cs := connect(t, config(t, standard(), dir))
	rel, _ := filepath.Rel(dir, outside)
	bad := []string{outside, rel, "..", "escape", "sub/../..", "missing", "app.js"}
	for _, tool := range []string{"detect_stack", "scan", "security_checklist", "explain_finding"} {
		for _, p := range bad {
			var out map[string]any
			args := map[string]any{"path": p, "finding_id": secret.ID}
			if tool == "detect_stack" || tool == "security_checklist" {
				delete(args, "finding_id")
			}
			if msg := call(t, cs, tool, args, &out); msg == "" {
				t.Errorf("%s accepted path %q", tool, p)
			}
		}
	}
	for _, p := range []string{"", ".", "sub", "sub/..", dir} {
		var proj engine.Project
		if msg := call(t, cs, "detect_stack", map[string]any{"path": p}, &proj); msg != "" {
			t.Errorf("rejected path %q: %s", p, msg)
		}
	}

	// A second --root allows the other directory, also through the symlink.
	cs2 := connect(t, config(t, standard(), dir, outside))
	for _, p := range []string{outside, "escape"} {
		var proj engine.Project
		if msg := call(t, cs2, "detect_stack", map[string]any{"path": p}, &proj); msg != "" {
			t.Errorf("--root %s: rejected %q: %s", outside, p, msg)
		}
	}
}

func TestWithin(t *testing.T) {
	cases := []struct {
		root, target string
		want         bool
	}{
		{"/a/b", "/a/b", true},
		{"/a/b", "/a/b/c", true},
		{"/a/b", "/a/b/..c", true}, // a name starting with "..", not a parent
		{"/a/b", "/a", false},
		{"/a/b", "/a/bc", false},
		{"/a/b", "/x", false},
	}
	for _, c := range cases {
		if got := within(c.root, c.target); got != c.want {
			t.Errorf("within(%q, %q) = %v", c.root, c.target, got)
		}
	}
}

func TestScannerTimeout(t *testing.T) {
	cfg := config(t, []engine.Scanner{&fake{name: "slow", block: true}}, project(t))
	cfg.Timeout = 50 * time.Millisecond
	cs := connect(t, cfg)
	var sum ScanSummary
	if msg := call(t, cs, "scan", nil, &sum); msg != "" {
		t.Fatal(msg)
	}
	if sum.Score.Overall.Pass != 0 || sum.Score.Overall.NotChecked != 1 || sum.Summary.Pass != 0 || sum.Summary.NotChecked != 1 ||
		len(sum.NotChecked) != 1 || sum.NotChecked[0].Tool != "slow" || sum.NotChecked[0].Reason == "" {
		t.Fatalf("timed-out scanner: summary %+v not_checked %+v", sum.Summary, sum.NotChecked)
	}
}

func TestCancelledScan(t *testing.T) {
	stopped := make(chan error, 1)
	cfg := config(t, []engine.Scanner{&fake{name: "slow", block: true, stopped: stopped}}, project(t))
	cfg.Timeout = time.Minute
	cs := connect(t, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "scan"}); err == nil {
		t.Fatal("cancelled call returned no error")
	}
	select {
	case err := <-stopped:
		if err == nil {
			t.Fatal("scanner stopped without a context error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelling the request did not stop the scanner")
	}
}

// A cancelled scan returns an error and is not cached, so a later checklist cannot serve its
// all-not_checked results as if they were a scan.
func TestCancelledScanNotCached(t *testing.T) {
	roots, err := NewRoots([]string{project(t)})
	if err != nil {
		t.Fatal(err)
	}
	s := &server{cfg: Config{Roots: roots, Scanners: []engine.Scanner{&fake{name: "slow", block: true}}, Timeout: time.Minute}, cache: map[string]report.Report{}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := s.scan(ctx, nil, ScanArgs{}); err == nil {
		t.Fatal("cancelled scan returned no error")
	}
	if len(s.cache) != 0 {
		t.Fatal("cancelled scan was cached")
	}
}

func TestMainUsage(t *testing.T) {
	cases := [][]string{
		{"--nope"},
		{"extra"},
		{"--timeout", "0s"},
		{"--root", filepath.Join(t.TempDir(), "missing")},
	}
	for _, args := range cases {
		var errb bytes.Buffer
		if code := Main(context.Background(), "test", args, nil, nil, &errb); code != 2 || errb.Len() == 0 {
			t.Errorf("Main(%v) = %d, stderr %q", args, code, errb.String())
		}
	}
}
