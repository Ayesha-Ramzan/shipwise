package fixproof

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// scanStub reports the given findings, or not_checked when skip is set.
type scanStub struct {
	findings []engine.Finding
	skip     bool
}

func (scanStub) Name() string                { return "stub" }
func (scanStub) Applies(engine.Project) bool { return true }
func (s scanStub) Scan(context.Context, engine.Project) engine.Result {
	if s.skip {
		return engine.Result{Tool: "stub", Status: engine.StatusNotChecked, Reason: "not installed"}
	}
	st := engine.StatusPass
	if len(s.findings) > 0 {
		st = engine.StatusFail
	}
	return engine.Result{Tool: "stub", Status: st, Findings: s.findings}
}

func vuln(id, file string, line int) engine.Finding {
	return engine.Finding{ID: id, Tool: "stub", RuleID: "sqli", Category: engine.CategorySecurity,
		Severity: engine.SeverityHigh, Location: engine.Location{File: file, Line: line}}
}

// goProject writes a tiny Go module. calc.go's body and calc_test.go are parameters.
func goProject(t *testing.T, calc, test string) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	root := t.TempDir()
	files := map[string]string{
		"go.mod":       "module example.com/p\n\ngo 1.21\n",
		"calc/calc.go": "package calc\n\n" + calc,
		"README.md":    "readme\n",
	}
	if test != "" {
		files["calc/calc_test.go"] = "package calc\n\nimport \"testing\"\n\n" + test
	}
	writeFiles(t, root, files)
	return root
}

const (
	goodCalc = "func Add(a, b int) int { return a + b }\n"
	goodTest = "func TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal(\"bad\") } }\n"
)

func TestVerify(t *testing.T) {
	base := []engine.Finding{vuln("v1", "calc/calc.go", 3)}
	cases := []struct {
		name        string
		calc, test  string
		changed     []string
		scanner     scanStub
		opts        Options
		proven      bool
		reasonHas   string
		wantFixed   int
		wantNew     int
		wantUnverif int
		selection   string
	}{
		{
			name: "build, related tests and re-scan pass", calc: goodCalc, test: goodTest,
			changed: []string{"calc/calc.go"}, opts: Options{Targets: []string{"v1"}},
			proven: true, wantFixed: 1, selection: "related",
		},
		{
			name: "moved finding is neither fixed nor new", calc: goodCalc, test: goodTest,
			changed: []string{"calc/calc.go"}, scanner: scanStub{findings: []engine.Finding{vuln("v1b", "calc/calc.go", 9)}},
			opts:   Options{lineMaps: map[string][]lineShift{"calc/calc.go": {{start: 1, newCount: 6}}}},
			proven: true, selection: "related",
		},
		{
			name: "target still there", calc: goodCalc, test: goodTest,
			changed: []string{"calc/calc.go"}, scanner: scanStub{findings: []engine.Finding{vuln("v1", "calc/calc.go", 3)}},
			opts: Options{Targets: []string{"v1"}}, reasonHas: "target finding v1 is not fixed",
		},
		{
			name: "build failure", calc: "func Add(a, b int) int { return a + }\n", test: goodTest,
			changed: []string{"calc/calc.go"}, reasonHas: "build (go) failed", wantFixed: 1,
		},
		{
			name: "test failure", calc: "func Add(a, b int) int { return a - b }\n", test: goodTest,
			changed: []string{"calc/calc.go"}, reasonHas: "tests (go) failed", wantFixed: 1,
		},
		{
			name: "test timeout", calc: goodCalc, test: "func TestSlow(t *testing.T) { select {} }\n",
			changed: []string{"calc/calc.go"}, opts: Options{Timeout: time.Second}, reasonHas: "timed out", wantFixed: 1,
			// "related" proves the timeout did not trigger a second, full-suite run.
			selection: "related",
		},
		{
			name: "no tests at all is not proven", calc: goodCalc,
			changed: []string{"calc/calc.go"}, reasonHas: "no tests ran", wantFixed: 1,
		},
		{
			name: "new finding introduced", calc: goodCalc, test: goodTest,
			changed: []string{"calc/calc.go"}, scanner: scanStub{findings: []engine.Finding{vuln("v1", "calc/calc.go", 3), {ID: "x", Tool: "stub", RuleID: "xss", Location: engine.Location{File: "calc/calc.go"}}}},
			reasonHas: "new findings", wantNew: 1,
		},
		{
			name: "scanner did not run: nothing counts as fixed", calc: goodCalc, test: goodTest,
			changed: []string{"calc/calc.go"}, scanner: scanStub{skip: true},
			reasonHas: "no scanner ran", wantUnverif: 1,
		},
		{
			name: "quick with nothing related", calc: goodCalc, test: goodTest,
			changed: []string{"README.md"}, opts: Options{Mode: ModeQuick}, reasonHas: "--quick", wantFixed: 1, selection: "related",
		},
		{
			name: "default falls back to the full suite", calc: goodCalc, test: goodTest,
			changed: []string{"README.md"}, proven: true, wantFixed: 1, selection: "full",
		},
		{
			name: "deep always runs the full suite", calc: goodCalc, test: goodTest,
			changed: []string{"calc/calc.go"}, opts: Options{Mode: ModeDeep}, proven: true, wantFixed: 1, selection: "full",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			root := goProject(t, c.calc, c.test)
			c.opts.Scanners = []engine.Scanner{c.scanner}
			o := VerifyWith(context.Background(), engine.Project{Root: root, Languages: []string{"go"}}, c.changed, base, c.opts)
			if o.Proven != c.proven {
				t.Fatalf("Proven = %v, want %v; reasons %q\ntests %+v", o.Proven, c.proven, o.Reasons, o.Tests)
			}
			if c.reasonHas != "" && !strings.Contains(strings.Join(o.Reasons, "|"), c.reasonHas) {
				t.Fatalf("reasons %q, want one containing %q", o.Reasons, c.reasonHas)
			}
			if len(o.Fixed) != c.wantFixed || len(o.Introduced) != c.wantNew || len(o.Unverified) != c.wantUnverif {
				t.Fatalf("fixed %d new %d unverified %d, want %d %d %d", len(o.Fixed), len(o.Introduced), len(o.Unverified), c.wantFixed, c.wantNew, c.wantUnverif)
			}
			if c.selection != "" && (len(o.Tests) != 1 || o.Tests[0].Selection != c.selection) {
				t.Fatalf("tests %+v, want selection %q", o.Tests, c.selection)
			}
		})
	}
}

func TestCompareScanIdentifiesTheSpecificFinding(t *testing.T) {
	first := vuln("first", "app.go", 3)
	second := vuln("second", "app.go", 9)
	moved := second
	moved.Location.Line = 8
	extra := vuln("other-file", "routes.go", 10)
	opts := Options{
		Targets:  []string{second.ID},
		lineMaps: map[string][]lineShift{"app.go": {{start: 3, oldCount: 1}}},
	}
	o := Outcome{
		Tests: []Step{{Name: "tests", Status: engine.StatusPass}},
		Scan:  ScanCheck{Results: []engine.Result{{Tool: first.Tool, Status: engine.StatusFail, Findings: []engine.Finding{moved, extra}}}},
	}
	all := []engine.Finding{first, second}
	compareScan(&o, all, opts)
	judge(&o, t.Context(), all, opts.Targets)
	if o.Proven || len(o.Fixed) != 1 || o.Fixed[0].ID != first.ID ||
		len(o.Introduced) != 1 || o.Introduced[0].ID != extra.ID ||
		!strings.Contains(strings.Join(o.Reasons, " "), "target finding second is not fixed") {
		t.Fatalf("incorrect whole-project proof: %+v", o)
	}
}

func TestRunTestSuitesFindsNestedModule(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "apps", "services", "calc")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"go.mod":       "module example.com/workspace/calc\n\ngo 1.21\n",
		"calc.go":      "package calc\n" + goodCalc,
		"calc_test.go": "package calc\nimport \"testing\"\n" + goodTest,
	} {
		if err := os.WriteFile(filepath.Join(nested, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	steps := RunTestSuites(t.Context(), root, 30*time.Second)
	if len(steps) != 1 || steps[0].Status != engine.StatusPass || !strings.Contains(steps[0].Name, "apps/services/calc") {
		t.Fatalf("nested test suite: %+v", steps)
	}
}

// Default-suite guard for #45 (the real check is TestGoBuildWritesNothing under -tags slow): the
// build step must discard its output (-o os.DevNull), and must not run a bare `go build`.
func TestGoBuildArgvDiscardsOutput(t *testing.T) {
	argv := goSuite{}.build(nil).argv
	want := []string{"go", "build", "-buildvcs=false", "-o", os.DevNull, "./..."}
	if !slices.Equal(argv, want) {
		t.Fatalf("go build argv = %v, want %v", argv, want)
	}
}

func TestVerifyNoSuiteAndCancel(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"index.html": "<p>hi</p>\n"})
	o := VerifyWith(context.Background(), engine.Project{Root: root}, []string{"index.html"}, nil, Options{Scanners: []engine.Scanner{scanStub{}}})
	if o.Proven || !strings.Contains(strings.Join(o.Reasons, "|"), "no test suite found") {
		t.Fatalf("a project without tests must not be proven: %+v", o)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	root = goProject(t, goodCalc, goodTest)
	o = VerifyWith(ctx, engine.Project{Root: root}, []string{"calc/calc.go"}, nil, Options{Scanners: []engine.Scanner{scanStub{}}})
	if o.Proven || !strings.Contains(strings.Join(o.Reasons, "|"), "interrupted") {
		t.Fatalf("a cancelled verification must not be proven: %q", o.Reasons)
	}
}

func TestNodeSuite(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"package.json":           `{"scripts":{"test":"jest","build":"tsc"},"devDependencies":{"jest":"29"}}`,
		"src/a.js":               "x\n",
		"node_modules/.bin/jest": "",
		"yarn.lock":              "",
	})
	s := newNodeSuite(root)
	if s.pm != "yarn" || s.full().reason != "" || s.build(nil).argv[0] != "yarn" {
		t.Fatalf("suite %+v", s)
	}
	rel := s.related([]string{"src/a.js", "README.md", "src/gone.js"})
	if rel == nil || !strings.HasSuffix(rel.argv[0], filepath.Join("node_modules", ".bin", "jest")) || rel.argv[len(rel.argv)-1] != "./src/a.js" {
		t.Fatalf("related = %+v", rel)
	}

	cases := map[string]string{
		`{"scripts":{"test":"echo \"Error: no test specified\" && exit 1"}}`: "no test script",
		`{}`: "no test script",
		`{"scripts":{"test":"jest"},"dependencies":{"x":"1"}}`: "not installed",
	}
	for pkg, want := range cases {
		r := t.TempDir()
		writeFiles(t, r, map[string]string{"package.json": pkg})
		if got := newNodeSuite(r).full().reason; !strings.Contains(got, want) {
			t.Errorf("%s: reason %q, want %q", pkg, got, want)
		}
	}
}

func TestPySuiteRelated(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"app/models.py":            "",
		"tests/test_models.py":     "",
		"tests/views_test.py":      "",
		".venv/lib/test_vendor.py": "",
	})
	s := pySuite{root: root, py: "python3"}
	rel := s.related([]string{"app/models.py", "app/views.py", "tests/test_other.py", "README.md"})
	if rel == nil {
		t.Fatal("no related tests")
	}
	got := strings.Join(rel.argv[len(rel.argv)-3:], " ")
	if got != "./tests/test_models.py ./tests/test_other.py ./tests/views_test.py" {
		t.Fatalf("related = %q", got)
	}
	if s.related([]string{"setup.cfg"}) != nil {
		t.Fatal("non-Python change must select nothing")
	}
	if empty := (pySuite{root: t.TempDir(), py: "python3"}).full(); !strings.Contains(empty.reason, "no tests found") {
		t.Fatalf("reason %q", empty.reason)
	}
}

func TestCounters(t *testing.T) {
	cases := []struct {
		name         string
		fn           countFunc
		out          string
		pass, failed int
	}{
		{"jest", countNode, "PASS a\nTests:       1 failed, 4 passed, 5 total\n", 4, 1},
		{"vitest", countNode, " Test Files  1 passed (1)\n      Tests  3 passed (3)\n", 3, 0},
		{"node --test", countNode, "# tests 2\n# pass 2\n# fail 0\n", 2, 0},
		{"mocha", countNode, "  5 passing (20ms)\n  1 failing\n", 5, 1},
		{"node unknown", countNode, "all good\n", -1, -1},
		{"pytest", countPytest, "..F\n==== 1 failed, 2 passed in 0.12s ====\n", 2, 1},
		{"pytest errors", countPytest, "1 error in 0.10s\n", 0, 1},
		{"cargo", countCargo, "test result: ok. 3 passed; 0 failed; 0 ignored\ntest result: FAILED. 1 passed; 2 failed;\n", 4, 2},
		{"go json", countGoJSON, `{"Action":"pass","Test":"TestA"}` + "\n" + `{"Action":"fail","Test":"TestB"}` + "\n" + `{"Action":"pass"}` + "\n", 1, 1},
	}
	for _, c := range cases {
		if p, f := c.fn(c.out); p != c.pass || f != c.failed {
			t.Errorf("%s: got %d/%d, want %d/%d", c.name, p, f, c.pass, c.failed)
		}
	}
	events := `{"Action":"run","Test":"TestA"}` + "\n" + `{"Action":"output","Test":"TestA","Output":"--- FAIL: TestA\n"}` + "\n" + "calc.go:3:1: syntax error\n"
	if got := string(goJSONText([]byte(events))); got != "--- FAIL: TestA\ncalc.go:3:1: syntax error\n" {
		t.Errorf("goJSONText = %q: users must see plain test output, not JSON events", got)
	}
	if got := pytestNotChecked(5, ""); got == "" {
		t.Error("pytest exit 5 must be not_checked")
	}
	if got := pytestNotChecked(1, "No module named pytest"); got == "" {
		t.Error("missing pytest must be not_checked")
	}
}

func TestMain(m *testing.M) {
	// Keep go's build cache out of the user's real one and off the network in temp modules.
	os.Setenv("GOFLAGS", "-mod=mod")
	os.Setenv("GOPROXY", "off")
	cleanup := installTestGo() // fake go by default, the real one with -tags slow
	code := m.Run()
	cleanup()
	os.Exit(code)
}
