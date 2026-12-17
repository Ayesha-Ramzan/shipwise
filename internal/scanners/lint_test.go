package scanners

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/toolchain"
)

var (
	_ engine.Scanner = (*Ruff)(nil)
	_ engine.Scanner = (*Biome)(nil)
	_ engine.Scanner = (*Semgrep)(nil)
)

func byRuleAt(fs []engine.Finding) map[string]engine.Finding {
	m := map[string]engine.Finding{}
	for _, f := range fs {
		m[f.RuleID+"@"+f.Location.String()] = f
	}
	return m
}

func TestParseRuff(t *testing.T) {
	got, err := parseRuff(readFixture(t, "ruff.json"), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Fatalf("got %d findings, want 5", len(got))
	}
	m := byRuleAt(got)
	cases := []struct {
		key      string
		severity engine.Severity
		category engine.Category
		solution string
	}{
		{"F401@app.py:1", engine.SeverityLow, engine.CategoryBug, "https://docs.astral.sh/ruff/rules/unused-import"},
		{"S602@app.py:9", engine.SeverityMedium, engine.CategorySecurity, "subprocess-popen-with-shell-equals-true"},
		{"invalid-syntax@broken.py:1", engine.SeverityHigh, engine.CategoryBug, "syntax error"},
	}
	for _, tc := range cases {
		f, ok := m[tc.key]
		if !ok {
			t.Errorf("%s missing; have %v", tc.key, keys(m))
			continue
		}
		if f.Severity != tc.severity || f.Category != tc.category || !strings.Contains(f.Solution, tc.solution) || f.Risk == "" {
			t.Errorf("%s = %+v", tc.key, f)
		}
	}
	// Two syntax errors on the same line but different columns must stay two findings.
	ids := map[string]bool{}
	for _, f := range got {
		if ids[f.ID] {
			t.Errorf("duplicate ID %s", f.ID)
		}
		ids[f.ID] = true
	}
}

func TestParseRuffEdgeCases(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    int
		wantErr bool
	}{
		{"[]", 0, false},
		{"", 0, true},
		{"null", 0, true},
		{"error: Failed to parse pyproject.toml", 0, true},
		{`[{"code":null,"name":"","message":"m","filename":"/work/proj/a.py","location":{"row":1,"column":1}}]`, 1, false},
	} {
		got, err := parseRuff([]byte(tc.in), root)
		if (err != nil) != tc.wantErr || len(got) != tc.want {
			t.Errorf("parseRuff(%q) = %d findings, err %v", tc.in, len(got), err)
		}
	}
}

func TestParseBiome(t *testing.T) {
	rep, err := parseBiome(readFixture(t, "biome-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if rep.processed != 2 || rep.toolError != "" {
		t.Fatalf("report = %+v", rep)
	}
	got := biomeFindings(rep.diags, root)
	if len(got) != 7 {
		t.Fatalf("got %d findings, want 7", len(got))
	}
	m := byRuleAt(got)
	cases := []struct {
		key      string
		severity engine.Severity
		category engine.Category
		solution string
	}{
		{"security/noGlobalEval@web/app.js:6", engine.SeverityHigh, engine.CategorySecurity, "https://biomejs.dev/linter/rules/no-global-eval"},
		{"suspicious/noDebugger@web/app.js:4", engine.SeverityMedium, engine.CategoryBug, "rules/no-debugger"},
		{"correctness/noUnusedVariables@web/app.js:1", engine.SeverityLow, engine.CategoryBug, "rules/no-unused-variables"},
		{"parse@web/broken.js:2", engine.SeverityHigh, engine.CategoryBug, "syntax error"},
	}
	for _, tc := range cases {
		f, ok := m[tc.key]
		if !ok {
			t.Errorf("%s missing; have %v", tc.key, keys(m))
			continue
		}
		if f.Severity != tc.severity || f.Category != tc.category || !strings.Contains(f.Solution, tc.solution) {
			t.Errorf("%s = %+v", tc.key, f)
		}
	}
}

func TestParseBiomeRejectsNonReports(t *testing.T) {
	for _, in := range []string{"", "null", `{"diagnostics":[]}`, `{"command":"format","summary":{}}`, "× Biome couldn't find a configuration"} {
		if _, err := parseBiome([]byte(in)); err == nil {
			t.Errorf("parseBiome(%q) accepted", in)
		}
	}
	rep, err := parseBiome([]byte(`{"command":"lint","summary":{"unchanged":3},"diagnostics":[{"severity":"error","category":"internalError/fs","message":"cannot read"}]}`))
	if err != nil || rep.toolError == "" {
		t.Fatalf("internal error not surfaced: %+v %v", rep, err)
	}
}

func TestParseSemgrep(t *testing.T) {
	got, err := parseSemgrep(readFixture(t, "semgrep.json"), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d findings", len(got))
	}
	shell, eval, info := got[0], got[1], got[2]
	if shell.Severity != engine.SeverityHigh || shell.Category != engine.CategorySecurity ||
		shell.Location != (engine.Location{File: "app.py", Line: 9, Column: 12}) ||
		!reflect.DeepEqual(shell.CWE, []string{"CWE-78"}) ||
		!reflect.DeepEqual(shell.OWASP, []string{"A01:2017", "A03:2021"}) ||
		!strings.Contains(shell.Solution, "stackoverflow.com") {
		t.Errorf("shell finding = %+v", shell)
	}
	// cwe/owasp given as a single string instead of a list.
	if eval.Severity != engine.SeverityMedium || !reflect.DeepEqual(eval.CWE, []string{"CWE-95"}) ||
		!reflect.DeepEqual(eval.OWASP, []string{"A03:2021"}) || strings.Contains(eval.Title, "\n") {
		t.Errorf("eval finding = %+v", eval)
	}
	if info.Severity != engine.SeverityLow || info.Category != engine.CategoryBug || info.CWE != nil {
		t.Errorf("best-practice finding = %+v", info)
	}
	for _, f := range got {
		if strings.Contains(f.Title+f.Risk+f.Solution, "requires login") {
			t.Errorf("matched source lines copied into finding: %+v", f)
		}
	}
}

func TestParseSemgrepEdgeCases(t *testing.T) {
	for _, tc := range []struct {
		in      string
		wantErr bool
	}{
		{`{"results":[],"errors":[]}`, false},
		{`{"errors":[{"message":"bad config"}]}`, true},
		{"", true},
		{"Semgrep CLI ...", true},
	} {
		if _, err := parseSemgrep([]byte(tc.in), root); (err != nil) != tc.wantErr {
			t.Errorf("parseSemgrep(%q) err = %v", tc.in, err)
		}
	}
}

func TestLintScanStatuses(t *testing.T) {
	type scanCase struct {
		name       string
		run        fakeRun
		ensure     ensureFunc
		wantStatus engine.CheckStatus
		wantReason string
		wantN      int
	}
	ruffOut := readFixture(t, "ruff.json")
	biomeOut := readFixture(t, "biome-report.json")
	semgrepOut := readFixture(t, "semgrep.json")
	suites := []struct {
		tool  string
		area  engine.Category
		make  func(ensureFunc, runFunc) engine.Scanner
		cases []scanCase
	}{
		{"ruff", engine.CategoryBug, func(e ensureFunc, r runFunc) engine.Scanner { return &Ruff{ensure: e, run: r} }, []scanCase{
			{"findings", fakeRun{stdout: ruffOut}, okEnsure, engine.StatusFail, "", 5},
			{"clean", fakeRun{stdout: []byte("[]")}, okEnsure, engine.StatusPass, "", 0},
			{"config error (exit 2)", fakeRun{code: 2, stderr: []byte("ruff failed: bad pyproject")}, okEnsure, engine.StatusNotChecked, "code 2: ruff failed", 0},
			{"missing", fakeRun{}, missingEnsure, engine.StatusNotChecked, "ruff not available", 0},
		}},
		{"biome", engine.CategoryBug, func(e ensureFunc, r runFunc) engine.Scanner { return &Biome{ensure: e, run: r} }, []scanCase{
			{"findings (exit 1)", fakeRun{stdout: biomeOut, code: 1}, okEnsure, engine.StatusFail, "", 7},
			{"clean", fakeRun{stdout: []byte(`{"command":"lint","summary":{"unchanged":4},"diagnostics":[]}`)}, okEnsure, engine.StatusPass, "", 0},
			{"bad config: exit 1, no report", fakeRun{code: 1, stderr: []byte("Biome exited because the configuration resulted in errors")}, okEnsure, engine.StatusNotChecked, "configuration resulted in errors", 0},
			{"no files processed", fakeRun{stdout: []byte(`{"command":"lint","summary":{"unchanged":0},"diagnostics":[]}`), code: 1}, okEnsure, engine.StatusNotChecked, "processed no files", 0},
			{"internal error on a file", fakeRun{stdout: []byte(`{"command":"lint","summary":{"unchanged":2},"diagnostics":[{"severity":"error","category":"internalError/fs","message":"denied"}]}`), code: 1}, okEnsure, engine.StatusNotChecked, "could not check every file", 0},
			{"exit 1 but no findings", fakeRun{stdout: []byte(`{"command":"lint","summary":{"unchanged":2},"diagnostics":[]}`), code: 1}, okEnsure, engine.StatusNotChecked, "none could be parsed", 0},
			{"crash", fakeRun{code: 101, stderr: []byte("thread main panicked")}, okEnsure, engine.StatusNotChecked, "code 101", 0},
		}},
		{"semgrep", engine.CategorySecurity, func(e ensureFunc, r runFunc) engine.Scanner { return &Semgrep{ensure: e, run: r} }, []scanCase{
			{"findings", fakeRun{stdout: semgrepOut}, okEnsure, engine.StatusFail, "", 3},
			{"clean", fakeRun{stdout: []byte(`{"results":[],"errors":[]}`)}, okEnsure, engine.StatusPass, "", 0},
			{"rules not downloadable (exit 2)", fakeRun{code: 2, stderr: []byte("Failed to download configuration")}, okEnsure, engine.StatusNotChecked, "Failed to download", 0},
			{"not installed / not opted in", fakeRun{}, func(context.Context, string) (string, error) {
				return "", errNoBuild
			}, engine.StatusNotChecked, "pipx install semgrep", 0},
		}},
	}
	for _, s := range suites {
		for _, tc := range s.cases {
			t.Run(s.tool+"/"+tc.name, func(t *testing.T) {
				r := tc.run
				res := s.make(tc.ensure, r.run).Scan(context.Background(), engine.Project{Root: t.TempDir()})
				if res.Tool != s.tool || res.Status != tc.wantStatus || len(res.Findings) != tc.wantN {
					t.Fatalf("result = %+v", res)
				}
				if !strings.Contains(res.Reason, tc.wantReason) {
					t.Fatalf("reason %q, want %q", res.Reason, tc.wantReason)
				}
				if res.Status != engine.StatusNotChecked && !reflect.DeepEqual(res.Categories, []engine.Category{s.area}) {
					t.Fatalf("areas = %v, want [%s]", res.Categories, s.area)
				}
			})
		}
	}
}

// errNoBuild is what toolchain returns for semgrep without the PATH opt-in.
var errNoBuild = fmt.Errorf("toolchain: semgrep: %w: hint", toolchain.ErrNoVerifiedBuild)

func TestLintArgvAndWorkdir(t *testing.T) {
	dir := t.TempDir()
	p := engine.Project{Root: dir}
	cases := []struct {
		name    string
		scan    func(runFunc)
		stdout  string
		want    []string
		reject  []string
		wantDir string
	}{
		{"ruff", func(r runFunc) { (&Ruff{ensure: okEnsure, run: r}).Scan(context.Background(), p) }, "[]",
			[]string{"check", "--output-format json", "--no-cache", "--exit-zero", "--extend-select S,B"}, []string{"--fix"}, dir},
		{"biome", func(r runFunc) { (&Biome{ensure: okEnsure, run: r}).Scan(context.Background(), p) }, `{"command":"lint","summary":{"unchanged":1},"diagnostics":[]}`,
			[]string{"lint", "--reporter=json", "--max-diagnostics=none"}, []string{"--write", "--fix", "--unsafe"}, dir},
		{"semgrep", func(r runFunc) { (&Semgrep{ensure: okEnsure, run: r}).Scan(context.Background(), p) }, `{"results":[]}`,
			[]string{"--config p/default", "--json", "--metrics=off", "--disable-version-check"}, []string{"auto", "--autofix"}, dir},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &fakeRun{stdout: []byte(tc.stdout)}
			tc.scan(r.run)
			args := strings.Join(r.gotArgs, " ")
			for _, w := range tc.want {
				if !strings.Contains(args, w) {
					t.Errorf("argv %q lacks %q", args, w)
				}
			}
			for _, bad := range tc.reject {
				if strings.Contains(args, bad) {
					t.Errorf("argv %q contains %q", args, bad)
				}
			}
			if r.gotArgs[len(r.gotArgs)-1] != dir || r.gotDir != tc.wantDir {
				t.Errorf("root/dir: argv %v, dir %q", r.gotArgs, r.gotDir)
			}
		})
	}
}

func TestApplies(t *testing.T) {
	py := engine.Project{Languages: []string{"python"}}
	ts := engine.Project{Languages: []string{"typescript"}}
	none := engine.Project{}
	cases := []struct {
		s    engine.Scanner
		p    engine.Project
		want bool
	}{
		{NewRuff(), py, true}, {NewRuff(), ts, false},
		{NewBiome(), ts, true}, {NewBiome(), engine.Project{Languages: []string{"javascript"}}, true}, {NewBiome(), py, false},
		{NewSemgrep(), py, true}, {NewSemgrep(), none, false},
		{NewGitleaks(), none, true}, {NewOSV(), none, true},
	}
	for _, tc := range cases {
		if got := tc.s.Applies(tc.p); got != tc.want {
			t.Errorf("%s.Applies(%v) = %v", tc.s.Name(), tc.p.Languages, got)
		}
	}
}

func TestRegistered(t *testing.T) {
	want := map[string]bool{"gitleaks": true, "osv-scanner": true, "semgrep": true, "biome": true, "ruff": true}
	for _, s := range engine.Registered() {
		delete(want, s.Name())
	}
	if len(want) != 0 {
		t.Fatalf("not registered via init(): %v", want)
	}
}

func TestRunArgvWorkdirAndEnv(t *testing.T) {
	dir := t.TempDir()
	out, _, code, err := runArgv(context.Background(), command{bin: "/usr/bin/env", dir: dir, env: []string{"SHIPWISE_T=1"}})
	if err != nil || code != 0 || !strings.Contains(string(out), "SHIPWISE_T=1") {
		t.Fatalf("env not passed: code=%d err=%v", code, err)
	}
	out, _, _, err = runArgv(context.Background(), command{bin: "/bin/pwd", dir: dir})
	if err != nil {
		t.Skip("no /bin/pwd")
	}
	if got, _ := filepath.EvalSymlinks(strings.TrimSpace(string(out))); got != mustEval(t, dir) {
		t.Fatalf("ran in %q, want %q", got, dir)
	}
}

func mustEval(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func keys(m map[string]engine.Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestBiomeKeepsUnknownDirectivesOutsideTailwind3(t *testing.T) {
	for _, tt := range []struct {
		version string
		want    int
	}{
		{"^3.4.17", 1},
		{"^4.0.0", 2},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(fmt.Sprintf(`{"devDependencies":{"tailwindcss":%q}}`, tt.version)), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "main.css"), []byte("@tailwind utilities;\n@tailwind wrong;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		data := []byte(`{"command":"lint","summary":{"unchanged":1},"diagnostics":[
			{"category":"lint/suspicious/noUnknownAtRules","message":"Unexpected unknown at-rule: tailwind ","location":{"path":"main.css","start":{"line":1}}},
			{"category":"lint/suspicious/noUnknownAtRules","message":"Unexpected unknown at-rule: tailwind ","location":{"path":"main.css","start":{"line":2}}}]}`)
		run := &seqRun{results: []fakeRun{{stdout: data, code: 1}}}
		result := (&Biome{ensure: okEnsure, run: run.run}).Scan(t.Context(), engine.Project{Root: dir})
		if len(result.Findings) != tt.want || result.Findings[tt.want-1].Location.Line != 2 {
			t.Fatalf("Tailwind %s: %+v", tt.version, result)
		}
	}
}
