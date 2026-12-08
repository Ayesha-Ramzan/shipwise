package scanners

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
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
	got, err := parseOSV(readFixture(t, "osv.json"), root)
	if err != nil {
		t.Fatal(err)
	}
	byRule := map[string]engine.Finding{}
	for _, f := range got {
		byRule[f.RuleID] = f
	}
	if len(got) != 4 || len(byRule) != 4 {
		t.Fatalf("got %d findings %v, want 4 (aliases grouped, ungrouped kept)", len(got), byRule)
	}
	if _, dup := byRule["PYSEC-2018-66"]; dup {
		t.Fatal("alias of a grouped advisory reported twice")
	}

	cases := []struct {
		rule     string
		severity engine.Severity
		solution string
		cwe      []string
	}{
		// CVSS 7.5 from the group → high.
		{"GHSA-562c-5r94-xh97", engine.SeverityHigh, "to a fixed version (0.12.3)", []string{"CWE-20"}},
		// No score → falls back to the advisory label MODERATE → medium.
		{"GHSA-5wv5-4vpf-pj6m", engine.SeverityMedium, "to a fixed version (1.0)", []string{"CWE-400"}},
		// CVSS 9.8 → critical; both ranges' fixed versions listed.
		{"GHSA-462w-v97r-4m45", engine.SeverityCritical, "to a fixed version (2.10.1, 2.11.0)", []string{"CWE-138", "CWE-693"}},
		// Ungrouped, no score, no label → medium (never info); no fix published.
		{"OSV-TEST-NOFIX-1", engine.SeverityMedium, "No fixed version of jinja2", nil},
	}
	for _, tc := range cases {
		f, ok := byRule[tc.rule]
		if !ok {
			t.Errorf("%s missing", tc.rule)
			continue
		}
		if f.Severity != tc.severity {
			t.Errorf("%s severity = %v, want %v", tc.rule, f.Severity, tc.severity)
		}
		if !strings.Contains(f.Solution, tc.solution) {
			t.Errorf("%s solution = %q, want it to contain %q", tc.rule, f.Solution, tc.solution)
		}
		if !reflect.DeepEqual(f.CWE, tc.cwe) {
			t.Errorf("%s CWE = %v, want %v", tc.rule, f.CWE, tc.cwe)
		}
		if f.Category != engine.CategoryDependency || f.Location.File != "requirements.txt" || f.Tool != "osv-scanner" {
			t.Errorf("%s: %+v", tc.rule, f)
		}
	}
	if f := byRule["GHSA-562c-5r94-xh97"]; !strings.Contains(f.Title, "flask@0.12.2") || !strings.Contains(f.Risk, "PYSEC-2018-66") {
		t.Errorf("title/risk do not name the package and all grouped ids: %+v", f)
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
			got, err := parseOSV([]byte(tc.in), root)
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
		{"vulns found (exit 1)", okEnsure, fakeRun{stdout: report, code: 1}, engine.StatusFail, "", 4},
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
			o := &OSV{ensure: tc.ensure, run: r.run, dbDir: "/cache/osv-db"}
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

func TestOSVArgvIsOffline(t *testing.T) {
	dir := t.TempDir()
	r := &fakeRun{stdout: []byte(`{"results":[]}`)}
	o := &OSV{ensure: okEnsure, run: r.run, dbDir: "/cache/osv-db"}
	o.Scan(context.Background(), engine.Project{Root: dir})
	args := strings.Join(r.gotArgs, " ")
	// Offline is a privacy guarantee: without it package names go to osv.dev.
	for _, want := range []string{"scan source -r", "--format json", "--offline", "--download-offline-databases"} {
		if !strings.Contains(args, want) {
			t.Errorf("argv %q lacks %q", args, want)
		}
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
