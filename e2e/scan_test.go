//go:build e2e

// Package e2e runs the built shipwise binary against the fixture apps in testdata/fixtures and
// checks the JSON report (schema_version 1) as a black box. Run with: go test -tags e2e ./e2e/...
//
// Tools are downloaded on first use (network allowed here, never in unit tests). A tool that is not
// registered, or reports not_checked, is logged as GATED and does not fail the run — unless it is
// required by SHIPWISE_E2E_REQUIRE_TOOLS: a comma-separated tool list, or "all". CI lists the tools
// Shipwise downloads itself, so a broken download cannot turn the run green by gating everything.
package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// report mirrors the fields of the schema_version 1 JSON report that these tests check.
type report struct {
	SchemaVersion int    `json:"schema_version"`
	Tool          string `json:"tool"`
	Project       struct {
		Root       string   `json:"root"`
		Languages  []string `json:"languages"`
		Frameworks []string `json:"frameworks"`
	} `json:"project"`
	Score struct {
		Label   string `json:"label"`
		Overall tally  `json:"overall"`
	} `json:"score"`
	Summary struct {
		Ran        int `json:"ran"`
		Pass       int `json:"pass"`
		Fail       int `json:"fail"`
		NotChecked int `json:"not_checked"`
		Findings   int `json:"findings"`
	} `json:"summary"`
	Checks []struct {
		Tool     string `json:"tool"`
		Status   string `json:"status"`
		Reason   string `json:"reason"`
		Findings int    `json:"findings"`
	} `json:"checks"`
	Findings []finding `json:"findings"`
	NotCheck []struct {
		Tool   string `json:"tool"`
		Reason string `json:"reason"`
	} `json:"not_checked"`
}

type tally struct {
	Pass       int  `json:"pass"`
	Fail       int  `json:"fail"`
	NotChecked int  `json:"not_checked"`
	Total      int  `json:"total"`
	Percent    *int `json:"percent"`
}

type finding struct {
	ID       string `json:"id"`
	Tool     string `json:"tool"`
	RuleID   string `json:"rule_id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Category string `json:"category"`
	Location struct {
		File string `json:"file"`
		Line int    `json:"line"`
	} `json:"location"`
}

// want is one finding a fixture must produce. Empty fields match anything. File is matched as a
// path suffix; Title as a substring, so advisory IDs that change over time are not hard-coded.
type want struct {
	Tool, Category, File, Rule, Title string
}

func (w want) String() string {
	return fmt.Sprintf("%s %s in %s (rule %q, title ~%q)", w.Tool, w.Category, w.File, w.Rule, w.Title)
}

func (w want) matches(f finding) bool {
	file := filepath.ToSlash(f.Location.File)
	return f.Tool == w.Tool &&
		(w.Category == "" || f.Category == w.Category) &&
		(w.File == "" || file == w.File || strings.HasSuffix(file, "/"+w.File)) &&
		(w.Rule == "" || f.RuleID == w.Rule) &&
		(w.Title == "" || strings.Contains(f.Title, w.Title))
}

// fixtures is the single table of expectations. Keep it in step with each fixture's README.
var fixtures = []struct {
	name       string
	languages  []string
	frameworks []string
	want       []want
	clean      bool // must produce zero findings and no failed check
	// mustNot are findings that would be false positives: the report must not contain a match.
	mustNot []want
	// gaps are planted flaws no check detects yet (#59). They are logged, never asserted; when a
	// check lands, its line moves into want.
	gaps []string
}{
	{
		name:       "node-express",
		languages:  []string{"javascript"},
		frameworks: []string{"express"},
		want: []want{
			{Tool: "gitleaks", Category: "secret", File: "config.js", Rule: "aws-access-token"},
			{Tool: "osv-scanner", Category: "dependency", File: "package-lock.json", Title: "lodash@4.17.15"},
			{Tool: "semgrep", Category: "security", File: "app.js"},
		},
	},
	{
		name:       "python-flask",
		languages:  []string{"python"},
		frameworks: []string{"flask"},
		want: []want{
			{Tool: "gitleaks", Category: "secret", File: "settings.py", Rule: "gitlab-pat"},
			{Tool: "osv-scanner", Category: "dependency", File: "requirements.txt", Title: "flask@0.12.2"},
			{Tool: "semgrep", Category: "security", File: "app.py"},
			{Tool: "ruff", Category: "security", File: "app.py", Rule: "S608"},
			{Tool: "ruff", Category: "security", File: "settings.py", Rule: "S105"},
		},
	},
	{
		// Typical flaws of an AI-built Next.js + Supabase app (#59). See its README.
		name:       "vibe-nextjs-supabase",
		languages:  []string{"javascript"},
		frameworks: []string{"nextjs"},
		want: []want{
			{Tool: "gitleaks", Category: "secret", File: ".env.local", Rule: "stripe-access-token"},
			{Tool: "osv-scanner", Category: "dependency", File: "package-lock.json", Title: "next@14.1.0"},
			{Tool: "deploy", File: ".env.local", Rule: "deploy/env-committed"},
			{Tool: "cross-layer", File: "app/notes/page.jsx", Rule: "crosslayer/call-without-route", Title: "/api/reports/export"},
			{Tool: "clientsecret", Category: "secret", File: ".env.local", Rule: "clientsecret/public-env-secret"},
			{Tool: "supabase", Category: "security", File: "lib/supabase.js", Rule: "supabase/service-role-client"},
			{Tool: "supabase", Category: "security", File: "supabase/migrations/0001_init.sql", Rule: "supabase/table-without-rls"},
			{Tool: "idor", Category: "security", File: "app/api/notes/[id]/route.js", Rule: "idor/unscoped-id-access", Title: "heuristic"},
			{Tool: "registry", Category: "dependency", File: "package.json", Rule: "registry/package-not-found", Title: "@shipwise-fixture/react-auth-helperz"},
			{Tool: "placeholder", Category: "security", File: "app/api/login/route.js", Rule: "placeholder/stub-auth", Title: "always returns true"},
			{Tool: "placeholder", Category: "secret", File: "app/api/login/route.js", Rule: "placeholder/hardcoded-credential", Title: "ADMIN_PASSWORD"},
			{Tool: "placeholder", Category: "bug", File: "app/api/login/route.js", Rule: "placeholder/todo-in-production"},
			{Tool: "placeholder", Category: "security", File: "app/api/notes/route.js", Rule: "placeholder/stack-trace-to-client"},
			{Tool: "abuse", Category: "security", File: "app/api/stripe/webhook/route.js", Rule: "abuse/unsigned-webhook", Title: "signature"},
			{Tool: "abuse", Category: "security", File: "app/api/login/route.js", Rule: "abuse/missing-rate-limit", Title: "Login"},
			{Tool: "abuse", Category: "security", File: "app/api/chat/route.js", Rule: "abuse/missing-rate-limit", Title: "AI"},
			{Tool: "cross-layer", Category: "security", File: "app/api/notes/route.js", Rule: "crosslayer/client-only-validation", Title: "POST /api/notes"},
		},
		// #60: app/api/notes/route.js exports POST and [id]/route.js serves /api/notes/<anything>,
		// so no API call in this app may be reported as "without a route" except /api/reports/export.
		mustNot: []want{
			{Tool: "cross-layer", Rule: "crosslayer/call-without-route", Title: "POST /api/notes"},
			{Tool: "cross-layer", Rule: "crosslayer/call-without-route", Title: "/api/notes/export"},
		},
		gaps: []string{},
	},
	{
		name:      "clean-go",
		languages: []string{"go"},
		clean:     true,
	},
}

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "shipwise-e2e-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		os.Exit(1)
	}
	binary = filepath.Join(dir, "shipwise")
	build := exec.Command("go", "build", "-o", binary, "./cmd/shipwise")
	build.Dir = ".." // module root
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e: building shipwise:", err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestFixtures(t *testing.T) {
	required := requiredTools(os.Getenv("SHIPWISE_E2E_REQUIRE_TOOLS"))
	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			rep, code := scan(t, fx.name)
			checkInvariants(t, rep, code)

			for _, l := range fx.languages {
				if !slices.Contains(rep.Project.Languages, l) {
					t.Errorf("languages = %v, want %q detected", rep.Project.Languages, l)
				}
			}
			for _, f := range fx.frameworks {
				if !slices.Contains(rep.Project.Frameworks, f) {
					t.Errorf("frameworks = %v, want %q detected", rep.Project.Frameworks, f)
				}
			}

			if fx.clean {
				for _, f := range rep.Findings {
					t.Errorf("clean fixture produced a finding: %s %s %s:%d %s", f.Tool, f.RuleID, f.Location.File, f.Location.Line, f.Title)
				}
				for _, c := range rep.Checks {
					if c.Status == "fail" {
						t.Errorf("clean fixture: check %s failed", c.Tool)
					}
				}
			}

			for _, w := range fx.want {
				status, reason, registered := checkStatus(rep, w.Tool)
				gated := ""
				switch {
				case !registered:
					gated = "tool not registered in this build"
				case status == "not_checked":
					gated = "tool did not run: " + reason
				}
				if gated != "" {
					if required(w.Tool) {
						t.Errorf("expected %s, but %s", w, gated)
					} else {
						t.Logf("GATED %s: %s", w, gated)
					}
					continue
				}
				if !slices.ContainsFunc(rep.Findings, w.matches) {
					t.Errorf("missing expected finding: %s\nfindings from %s: %s", w, w.Tool, describe(rep.Findings, w.Tool))
				}
			}
			for _, w := range fx.mustNot {
				if i := slices.IndexFunc(rep.Findings, w.matches); i >= 0 {
					t.Errorf("false positive: %s\nreported: %s", w, rep.Findings[i].Title)
				}
			}
			for _, g := range fx.gaps {
				t.Logf("GAP (#59, not detected yet): %s", g)
			}
		})
	}
}

// scan copies a fixture to a temp dir and scans the copy. The copy keeps the fixture tree from ever
// being written to, and gives every tool an ordinary path: osv-scanner finds no package sources
// below a hidden directory, such as a worktree under .claude/.
func scan(t *testing.T, name string) (report, int) {
	t.Helper()
	root := filepath.Join(t.TempDir(), name)
	if err := os.CopyFS(root, os.DirFS(filepath.Join("..", "testdata", "fixtures", name))); err != nil {
		t.Fatalf("copying fixture: %v", err)
	}
	out := filepath.Join(t.TempDir(), "report.json")
	cmd := exec.Command(binary, "scan", "--online", "--format", "json", "--output", out, root)
	cmd.Env = append(os.Environ(), "NO_COLOR=1")
	combined, err := cmd.CombinedOutput()
	code := 0
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	case err != nil:
		t.Fatalf("running shipwise: %v", err)
	}
	if code != 0 && code != 1 {
		t.Fatalf("shipwise scan exit %d (want 0 or 1):\n%s", code, combined)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading report: %v\n%s", err, combined)
	}
	var rep report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("report is not valid JSON: %v\n%s", err, data)
	}
	t.Logf("%s: exit %d, ran %d, not_checked %d, findings %d", name, code, rep.Summary.Ran, rep.Summary.NotChecked, rep.Summary.Findings)
	return rep, code
}

// checkInvariants holds for every report: honest statuses, consistent counts, exit code matches
// severity, and no score when nothing ran.
func checkInvariants(t *testing.T, rep report, code int) {
	t.Helper()
	if rep.SchemaVersion != 1 || rep.Tool != "shipwise" {
		t.Errorf("schema_version=%d tool=%q, want 1 and shipwise", rep.SchemaVersion, rep.Tool)
	}
	byTool := map[string]int{}
	for _, f := range rep.Findings {
		byTool[f.Tool]++
	}
	notChecked := 0
	for _, c := range rep.Checks {
		switch c.Status {
		case "pass":
			if c.Findings != 0 || byTool[c.Tool] != 0 {
				t.Errorf("check %s is pass but has findings", c.Tool)
			}
		case "fail":
		case "not_checked":
			notChecked++
			if strings.TrimSpace(c.Reason) == "" {
				t.Errorf("check %s is not_checked without a reason", c.Tool)
			}
			if byTool[c.Tool] != 0 {
				t.Errorf("check %s is not_checked but has findings", c.Tool)
			}
		default:
			t.Errorf("check %s has status %q, want pass|fail|not_checked", c.Tool, c.Status)
		}
	}
	if rep.Summary.NotChecked != notChecked || len(rep.NotCheck) != notChecked {
		t.Errorf("not_checked: summary %d, list %d, checks %d", rep.Summary.NotChecked, len(rep.NotCheck), notChecked)
	}
	if rep.Summary.Findings != len(rep.Findings) {
		t.Errorf("summary.findings = %d, findings list has %d", rep.Summary.Findings, len(rep.Findings))
	}
	if rep.Summary.Ran == 0 && rep.Score.Overall.Percent != nil {
		t.Errorf("no check ran but overall percent = %d; want null (no score)", *rep.Score.Overall.Percent)
	}
	high := slices.ContainsFunc(rep.Findings, func(f finding) bool {
		return f.Severity == "high" || f.Severity == "critical"
	})
	if want := map[bool]int{true: 1, false: 0}[high]; code != want {
		t.Errorf("exit code %d, want %d (high/critical finding present: %v)", code, want, high)
	}
}

// requiredTools parses SHIPWISE_E2E_REQUIRE_TOOLS: "" requires none, "all" every tool, otherwise a
// comma-separated list of tool names.
func requiredTools(env string) func(tool string) bool {
	env = strings.TrimSpace(env)
	if env == "all" {
		return func(string) bool { return true }
	}
	set := map[string]bool{}
	for _, t := range strings.Split(env, ",") {
		if t = strings.TrimSpace(t); t != "" {
			set[t] = true
		}
	}
	return func(tool string) bool { return set[tool] }
}

func checkStatus(rep report, tool string) (status, reason string, registered bool) {
	for _, c := range rep.Checks {
		if c.Tool == tool {
			return c.Status, c.Reason, true
		}
	}
	return "", "", false
}

func describe(fs []finding, tool string) string {
	var b strings.Builder
	for _, f := range fs {
		if f.Tool == tool {
			fmt.Fprintf(&b, "\n  %s %s %s:%d %s", f.Category, f.RuleID, f.Location.File, f.Location.Line, f.Title)
		}
	}
	if b.Len() == 0 {
		return "none"
	}
	return b.String()
}
