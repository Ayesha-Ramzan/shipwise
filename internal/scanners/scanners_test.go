package scanners

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/toolchain"
)

// Compile-time proof both wrappers satisfy the engine contract.
var (
	_ engine.Scanner = (*Gitleaks)(nil)
	_ engine.Scanner = (*OSV)(nil)
)

const root = "/work/proj"

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseGitleaks(t *testing.T) {
	data := readFixture(t, "gitleaks.json")
	got, err := parseGitleaks(data, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2", len(got))
	}
	f := got[0]
	want := engine.Finding{
		ID:       "gitleaks|github-pat|src/config.py:2",
		Tool:     "gitleaks",
		RuleID:   "github-pat",
		Severity: engine.SeverityHigh,
		Category: engine.CategorySecret,
		Location: engine.Location{File: "src/config.py", Line: 2, Column: 18},
		CWE:      []string{"CWE-798"},
		OWASP:    []string{"A07:2021"},
	}
	if f.ID != want.ID || f.Tool != want.Tool || f.RuleID != want.RuleID || f.Severity != want.Severity ||
		f.Category != want.Category || f.Location != want.Location ||
		!reflect.DeepEqual(f.CWE, want.CWE) || !reflect.DeepEqual(f.OWASP, want.OWASP) {
		t.Fatalf("finding = %+v", f)
	}
	if !strings.Contains(f.Title, "GitHub Personal Access Token") || f.Risk == "" || !strings.Contains(f.Solution, "rotate") {
		t.Fatalf("missing problem/risk/solution text: %+v", f)
	}
	if got[1].Location.File != "src/pay.js" {
		t.Fatalf("second finding at %s", got[1].Location)
	}
	// The secret value must never be copied into any Finding field.
	for _, f := range got {
		if strings.Contains(f.Title+f.Risk+f.Solution+f.ID, "REDACTED") {
			t.Fatalf("report Match/Secret leaked into finding: %+v", f)
		}
	}
}

func TestParseGitleaksEdgeCases(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    int
		wantErr bool
	}{
		{"no leaks", "[]\n", 0, false},
		{"empty file", "", 0, true},
		{"truncated", `[{"RuleID":"x"`, 0, true},
		{"wrong shape", `{"leaks":[]}`, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseGitleaks([]byte(tc.in), root)
			if (err != nil) != tc.wantErr || len(got) != tc.want {
				t.Fatalf("got %d findings, err %v", len(got), err)
			}
		})
	}
}

func TestParseOSV(t *testing.T) {
	got, err := parseOSV(readFixture(t, "osv.json"), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	byRule := map[string]engine.Finding{}
	for _, f := range got {
		byRule[f.RuleID] = f
	}
	// One finding per vulnerable package version, not per advisory.
	if len(got) != 2 || len(byRule) != 2 {
		t.Fatalf("got %d findings %v, want 2 (flask, jinja2)", len(got), byRule)
	}

	cases := []struct {
		rule     string
		title    string
		severity engine.Severity
		risk     []string
		solution string
		cwe      []string
	}{
		// Group CVSS 7.5 → high beats the MODERATE label of the second advisory.
		{"flask@0.12.2", "flask@0.12.2: 2 known vulnerabilities", engine.SeverityHigh,
			[]string{"GHSA-562c-5r94-xh97 / PYSEC-2018-66 (high)", "GHSA-5wv5-4vpf-pj6m (medium)"},
			"to 1.0 (the lowest version that fixes all of them)", []string{"CWE-20", "CWE-400"}},
		// CVSS 9.8 → critical. The GIT range's commit hash is never an upgrade target, and the
		// ungrouped, no-fix advisory is named instead of dropped.
		{"jinja2@2.10", "jinja2@2.10: 2 known vulnerabilities", engine.SeverityCritical,
			[]string{"GHSA-462w-v97r-4m45 (critical)", "OSV-TEST-NOFIX-1 (medium)"},
			"to 2.10.1 to fix 1 of 2; no fixed version is published for OSV-TEST-NOFIX-1", []string{"CWE-138", "CWE-693"}},
	}
	for _, tc := range cases {
		f, ok := byRule[tc.rule]
		if !ok {
			t.Errorf("%s missing", tc.rule)
			continue
		}
		if f.Title != tc.title || f.Severity != tc.severity {
			t.Errorf("%s: title %q severity %v", tc.rule, f.Title, f.Severity)
		}
		for _, r := range tc.risk {
			if !strings.Contains(f.Risk, r) {
				t.Errorf("%s risk = %q, want it to contain %q", tc.rule, f.Risk, r)
			}
		}
		if !strings.Contains(f.Solution, tc.solution) || strings.Contains(f.Solution, "a2a6c930") {
			t.Errorf("%s solution = %q, want it to contain %q", tc.rule, f.Solution, tc.solution)
		}
		if !reflect.DeepEqual(f.CWE, tc.cwe) {
			t.Errorf("%s CWE = %v, want %v", tc.rule, f.CWE, tc.cwe)
		}
		if f.Category != engine.CategoryDependency || f.Location.File != "requirements.txt" || f.Tool != "osv-scanner" {
			t.Errorf("%s: %+v", tc.rule, f)
		}
	}
}

func TestParseOSVLodashOneFindingLowestFix(t *testing.T) {
	// Real advisory records for lodash@4.17.15 (from the OSV npm database). They also list sibling
	// packages (lodash-es, lodash.template, lodash-rails) with other fixes, which must not count.
	got, err := parseOSV(readFixture(t, "osv-lodash.json"), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings, want exactly 1 for lodash", len(got))
	}
	f := got[0]
	if f.Title != "lodash@4.17.15: 5 known vulnerabilities" || f.Severity != engine.SeverityHigh || f.Location.File != "package-lock.json" {
		t.Fatalf("finding = %+v", f)
	}
	for _, id := range []string{"GHSA-29mw-wpgm-hmr9", "GHSA-35jh-r3h4-6jhm", "GHSA-p6mc-m468-83gw", "GHSA-r5fr-rjxr-66jc", "GHSA-xxjr-mmjv-4gpg"} {
		if !strings.Contains(f.Risk, id) {
			t.Errorf("risk does not list %s: %q", id, f.Risk)
		}
	}
	// Highest severity first in the list.
	if !strings.Contains(f.Risk, "lodash 4.17.15, exploitable through any code path that uses the package: GHSA-r5fr-rjxr-66jc (high)") {
		t.Errorf("advisories not ordered by severity: %q", f.Risk)
	}
	want := "Upgrade lodash from 4.17.15 to 4.18.0 (the lowest version that fixes all of them)"
	if !strings.HasPrefix(f.Solution, want) {
		t.Errorf("solution = %q, want prefix %q", f.Solution, want)
	}
}

func TestParseOSVEdgeCases(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    int
		wantErr bool
	}{
		{"no vulnerabilities", `{"results":[]}`, 0, false},
		{"empty", "", 0, true},
		{"no results field", `{}`, 0, true},
		{"not json", "Scanning dir ...", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseOSV([]byte(tc.in), root, nil)
			if (err != nil) != tc.wantErr || len(got) != tc.want {
				t.Fatalf("got %d findings, err %v", len(got), err)
			}
		})
	}
}

func TestOSVSeverityBands(t *testing.T) {
	cases := []struct {
		score, label string
		want         engine.Severity
	}{
		{"9.0", "", engine.SeverityCritical},
		{"8.9", "LOW", engine.SeverityHigh}, // a score wins over the label
		{"4.0", "", engine.SeverityMedium},
		{"3.9", "", engine.SeverityLow},
		{"", "CRITICAL", engine.SeverityCritical},
		{"n/a", "", engine.SeverityMedium},
		{"0", "", engine.SeverityMedium},
	}
	for _, tc := range cases {
		if got := osvSeverity(tc.score, tc.label); got != tc.want {
			t.Errorf("osvSeverity(%q,%q) = %v, want %v", tc.score, tc.label, got, tc.want)
		}
	}
}

// fakeRun records the argv and returns canned process results.
type fakeRun struct {
	stdout, stderr []byte
	code           int
	err            error
	report         []byte // written to --report-path when set (gitleaks)
	gotBin         string
	gotArgs        []string
	gotEnv         []string
	gotDir         string
}

func (f *fakeRun) run(_ context.Context, c command) ([]byte, []byte, int, error) {
	f.gotBin, f.gotArgs, f.gotEnv, f.gotDir = c.bin, c.args, c.env, c.dir
	args := c.args
	if f.report != nil {
		for i, a := range args {
			if a == "--report-path" && i+1 < len(args) {
				if err := os.WriteFile(args[i+1], f.report, 0o600); err != nil {
					return nil, nil, -1, err
				}
			}
		}
	}
	return f.stdout, f.stderr, f.code, f.err
}

func okEnsure(context.Context, string) (string, error) { return "/cache/tool", nil }

func missingEnsure(context.Context, string) (string, error) {
	return "", errors.New("toolchain: gitleaks 8.30.1: download failed: no network")
}

func TestGitleaksScan(t *testing.T) {
	dir := t.TempDir()
	report := readFixture(t, "gitleaks.json")
	cases := []struct {
		name       string
		ensure     ensureFunc
		run        fakeRun
		wantStatus engine.CheckStatus
		wantReason string
		wantN      int
	}{
		{"findings", okEnsure, fakeRun{report: report}, engine.StatusFail, "", 2},
		{"clean", okEnsure, fakeRun{report: []byte("[]\n")}, engine.StatusPass, "", 0},
		{"tool missing", missingEnsure, fakeRun{}, engine.StatusNotChecked, "gitleaks not available", 0},
		{"crash", okEnsure, fakeRun{code: 2, stderr: []byte("panic: boom")}, engine.StatusNotChecked, "code 2: panic: boom", 0},
		{"killed", okEnsure, fakeRun{code: -1, err: errors.New("signal: killed")}, engine.StatusNotChecked, "did not finish", 0},
		{"no report written", okEnsure, fakeRun{}, engine.StatusNotChecked, "wrote no report", 0},
		{"garbage report", okEnsure, fakeRun{report: []byte("not json")}, engine.StatusNotChecked, "unreadable", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.run
			g := &Gitleaks{ensure: tc.ensure, run: r.run}
			res := g.Scan(context.Background(), engine.Project{Root: dir})
			if res.Status != tc.wantStatus || len(res.Findings) != tc.wantN || res.Tool != "gitleaks" {
				t.Fatalf("result = %+v", res)
			}
			if !strings.Contains(res.Reason, tc.wantReason) {
				t.Fatalf("reason %q, want %q", res.Reason, tc.wantReason)
			}
		})
	}
}

func TestGitleaksArgv(t *testing.T) {
	dir := t.TempDir()
	r := &fakeRun{report: []byte("[]")}
	g := &Gitleaks{ensure: okEnsure, run: r.run}
	g.Scan(context.Background(), engine.Project{Root: dir})
	if r.gotBin != "/cache/tool" {
		t.Fatalf("ran %q, not the toolchain binary", r.gotBin)
	}
	args := strings.Join(r.gotArgs, " ")
	for _, want := range []string{"dir " + dir, "--report-format json", "--redact", "--exit-code 0"} {
		if !strings.Contains(args, want) {
			t.Errorf("argv %q lacks %q", args, want)
		}
	}
}

func TestOSVScan(t *testing.T) {
	dir := t.TempDir()
	report := readFixture(t, "osv.json")
	cases := []struct {
		name       string
		ensure     ensureFunc
		run        fakeRun
		wantStatus engine.CheckStatus
		wantReason string
		wantN      int
	}{
		{"vulns found (exit 1)", okEnsure, fakeRun{stdout: report, code: 1}, engine.StatusFail, "", 2},
		{"clean (exit 0)", okEnsure, fakeRun{stdout: []byte(`{"results":[]}`)}, engine.StatusPass, "", 0},
		{"no lockfile (exit 128) is not a pass", okEnsure, fakeRun{code: 128}, engine.StatusNotChecked, "no supported dependency lockfile", 0},
		{"general error (exit 127)", okEnsure, fakeRun{code: 127, stderr: []byte("offline db missing")}, engine.StatusNotChecked, "code 127: offline db missing", 0},
		{"tool missing", missingEnsure, fakeRun{}, engine.StatusNotChecked, "osv-scanner not available", 0},
		{"killed", okEnsure, fakeRun{code: -1, err: context.DeadlineExceeded}, engine.StatusNotChecked, "did not finish", 0},
		{"garbage stdout", okEnsure, fakeRun{stdout: []byte("oops")}, engine.StatusNotChecked, "unreadable", 0},
		{"exit 1 but nothing parsed", okEnsure, fakeRun{stdout: []byte(`{"results":[]}`), code: 1}, engine.StatusNotChecked, "none could be parsed", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.run
			o := &OSV{ensure: tc.ensure, run: r.run, db: &fakeDB{}, dbDir: "/cache/osv-db"}
			res := o.Scan(context.Background(), engine.Project{Root: dir})
			if res.Status != tc.wantStatus || len(res.Findings) != tc.wantN || res.Tool != "osv-scanner" {
				t.Fatalf("result = %+v", res)
			}
			if !strings.Contains(res.Reason, tc.wantReason) {
				t.Fatalf("reason %q, want %q", res.Reason, tc.wantReason)
			}
		})
	}
}

// fakeDB records which ecosystem databases were requested and fails as configured.
type fakeDB struct {
	asked []string
	err   map[string]error
}

func (f *fakeDB) Ensure(_ context.Context, eco string) error {
	f.asked = append(f.asked, eco)
	return f.err[eco]
}

// seqRun returns a different canned result on each call (osv-scanner's first and retry runs).
type seqRun struct {
	results []fakeRun
	calls   int
}

func (s *seqRun) run(ctx context.Context, c command) ([]byte, []byte, int, error) {
	r := &s.results[s.calls]
	s.calls++
	return r.run(ctx, c)
}

func TestOSVDatabases(t *testing.T) {
	report := readFixture(t, "osv-lodash.json")
	missingPyPI := []byte(`level=ERROR msg="could not load db for PyPI ecosystem: no offline version of the OSV database is available"`)
	cases := []struct {
		name       string
		files      []string
		db         *fakeDB
		runs       []fakeRun
		wantAsked  []string
		wantRuns   int
		wantStatus engine.CheckStatus
		wantReason string
		wantWarn   string
	}{
		{"predicted ecosystem fetched before the scan",
			[]string{"package-lock.json"}, &fakeDB{},
			[]fakeRun{{stdout: report, code: 1}},
			[]string{"npm"}, 1, engine.StatusFail, "", ""},
		{"no database and no way to get it is not_checked, osv never runs",
			[]string{"package-lock.json"}, &fakeDB{err: map[string]error{"npm": toolchain.ErrVulnDBMissing}},
			nil,
			[]string{"npm"}, 0, engine.StatusNotChecked, "vulnerability database not available", ""},
		{"stale database still scans, with a warning",
			[]string{"package-lock.json"}, &fakeDB{err: map[string]error{"npm": fmt.Errorf("%w (npm): offline", toolchain.ErrVulnDBStale)}},
			[]fakeRun{{stdout: report, code: 1}},
			[]string{"npm"}, 1, engine.StatusFail, "", "using the existing copy"},
		{"unpredicted ecosystem: fetch what osv-scanner names and retry once",
			[]string{"package-lock.json"}, &fakeDB{},
			[]fakeRun{{stdout: []byte(`{"results":[]}`), stderr: missingPyPI}, {stdout: report, code: 1}},
			[]string{"npm", "PyPI"}, 2, engine.StatusFail, "", ""},
		{"still missing after the retry is not_checked, never a pass",
			nil, &fakeDB{},
			[]fakeRun{{stdout: []byte(`{"results":[]}`), stderr: missingPyPI}, {stdout: []byte(`{"results":[]}`), stderr: missingPyPI}},
			[]string{"PyPI"}, 2, engine.StatusNotChecked, "no vulnerability database could be loaded for PyPI", ""},
		{"retry fetch fails",
			nil, &fakeDB{err: map[string]error{"PyPI": toolchain.ErrVulnDBMissing}},
			[]fakeRun{{stdout: []byte(`{"results":[]}`), stderr: missingPyPI}},
			[]string{"PyPI"}, 1, engine.StatusNotChecked, "vulnerability database not available", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, f), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			runs := &seqRun{results: append(tc.runs, fakeRun{})}
			var warn strings.Builder
			o := &OSV{ensure: okEnsure, run: runs.run, db: tc.db, dbDir: "/cache/osv-db", warn: &warn}
			res := o.Scan(context.Background(), engine.Project{Root: dir})
			if res.Status != tc.wantStatus || !strings.Contains(res.Reason, tc.wantReason) {
				t.Fatalf("result = %+v", res)
			}
			if !reflect.DeepEqual(tc.db.asked, tc.wantAsked) || runs.calls != tc.wantRuns {
				t.Fatalf("databases asked %v, osv runs %d; want %v, %d", tc.db.asked, runs.calls, tc.wantAsked, tc.wantRuns)
			}
			if !strings.Contains(warn.String(), tc.wantWarn) {
				t.Fatalf("warning %q, want %q", warn.String(), tc.wantWarn)
			}
		})
	}
}

func TestOSVNoDatabaseLocation(t *testing.T) {
	r := &fakeRun{stdout: []byte(`{"results":[]}`)}
	res := (&OSV{ensure: okEnsure, run: r.run}).Scan(context.Background(), engine.Project{Root: t.TempDir()})
	if res.Status != engine.StatusNotChecked || r.gotArgs != nil {
		t.Fatalf("result = %+v (ran: %v)", res, r.gotArgs != nil)
	}
}

func TestLockfileEcosystems(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{
		"package-lock.json",
		"api/requirements-dev.txt",
		"svc/go.mod",
		"package.json",                 // no lockfile: does not by itself pull the npm db
		"node_modules/x/Cargo.lock",    // dependency installs are skipped
		"a/b/c/d/e/f/g/Gemfile.lock",   // too deep
		".git/modules/x/composer.lock", // VCS data skipped
		"tools/Cargo.lock",             // found
		"docs/requirements.txt.bak",    // not a requirements file
	} {
		p := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := lockfileEcosystems(dir)
	want := []string{"Go", "PyPI", "crates.io", "npm"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("lockfileEcosystems = %v, want %v", got, want)
	}
	if got := lockfileEcosystems(t.TempDir()); len(got) != 0 {
		t.Fatalf("empty dir predicted %v", got)
	}
}

func TestOSVArgvIsOffline(t *testing.T) {
	dir := t.TempDir()
	r := &fakeRun{stdout: []byte(`{"results":[]}`)}
	o := &OSV{ensure: okEnsure, run: r.run, db: &fakeDB{}, dbDir: "/cache/osv-db"}
	o.Scan(context.Background(), engine.Project{Root: dir})
	args := strings.Join(r.gotArgs, " ")
	// Offline is a privacy guarantee: without it package names go to osv.dev.
	for _, want := range []string{"scan source -r", "--format json", "--offline"} {
		if !strings.Contains(args, want) {
			t.Errorf("argv %q lacks %q", args, want)
		}
	}
	// Shipwise refreshes the databases itself (at most daily); osv-scanner must not re-download.
	if strings.Contains(args, "--download-offline-databases") {
		t.Errorf("argv %q lets osv-scanner download databases", args)
	}
	if r.gotArgs[len(r.gotArgs)-1] != dir {
		t.Errorf("root not last argv: %v", r.gotArgs)
	}
	if !reflect.DeepEqual(r.gotEnv, []string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/cache/osv-db"}) {
		t.Errorf("env = %v", r.gotEnv)
	}
}

func TestRelativeRootBecomesAbsolute(t *testing.T) {
	// A directory literally named like a flag must reach the tool as a path, not an option.
	t.Chdir(t.TempDir())
	if err := os.Mkdir("--config=evil.toml", 0o755); err != nil {
		t.Fatal(err)
	}
	r := &fakeRun{report: []byte("[]")}
	g := &Gitleaks{ensure: okEnsure, run: r.run}
	if res := g.Scan(context.Background(), engine.Project{Root: "--config=evil.toml"}); res.Status != engine.StatusPass {
		t.Fatalf("result = %+v", res)
	}
	if !filepath.IsAbs(r.gotArgs[1]) {
		t.Fatalf("root passed as %q", r.gotArgs[1])
	}
}

func TestMissingRootIsNotChecked(t *testing.T) {
	// A tool pointed at a missing path may report zero findings; that must not become a pass.
	missing := filepath.Join(t.TempDir(), "gone")
	file := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{missing, file} {
		gr := &fakeRun{report: []byte("[]")}
		or := &fakeRun{stdout: []byte(`{"results":[]}`)}
		for _, s := range []engine.Scanner{
			&Gitleaks{ensure: okEnsure, run: gr.run},
			&OSV{ensure: okEnsure, run: or.run},
		} {
			if res := s.Scan(context.Background(), engine.Project{Root: root}); res.Status != engine.StatusNotChecked {
				t.Errorf("%s on %s: %+v", s.Name(), root, res)
			}
		}
		if gr.gotArgs != nil || or.gotArgs != nil {
			t.Errorf("tool ran on invalid root %s", root)
		}
	}
}

func TestRunArgvNoShell(t *testing.T) {
	// A shell metacharacter in an argument must arrive literally, proving no shell parses argv.
	out, _, code, err := runArgv(context.Background(), command{bin: "/bin/echo", args: []string{"a;b", "$(id)"}})
	if err != nil || code != 0 || strings.TrimSpace(string(out)) != "a;b $(id)" {
		t.Fatalf("out=%q code=%d err=%v", out, code, err)
	}
	falseBin, lerr := exec.LookPath("false")
	if lerr != nil {
		t.Skip("no false(1) on this system")
	}
	_, _, code, err = runArgv(context.Background(), command{bin: falseBin})
	if err != nil || code != 1 {
		t.Fatalf("exit code not reported: code=%d err=%v", code, err)
	}
	if _, _, _, err = runArgv(context.Background(), command{bin: "/nonexistent/tool"}); err == nil {
		t.Fatal("missing binary not reported as error")
	}
}

func TestNewConstructorsUseToolchain(t *testing.T) {
	if NewGitleaks().ensure == nil || NewOSV().ensure == nil {
		t.Fatal("constructors must resolve binaries through internal/toolchain")
	}
	if NewGitleaks().Name() != "gitleaks" || NewOSV().Name() != "osv-scanner" {
		t.Fatal("names")
	}
}
