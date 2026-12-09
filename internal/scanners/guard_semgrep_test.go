package scanners

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func mkTree(t *testing.T, root string, files ...string) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// The recording (testdata/guard-semgrep.json) is semgrep 1.188.0 running the Guard pack on copies
// of qa's exfil-ssh and shell-exec fixtures plus a syntax-broken file.
var recordedGuardTargets = []string{
	"exfil-ssh/index.js", "exfil-ssh/package.json",
	"shell-exec/broken.js", "shell-exec/index.js", "shell-exec/package.json",
}

func guardRecording(t *testing.T, root string) []byte {
	t.Helper()
	return []byte(strings.ReplaceAll(string(readFixture(t, "guard-semgrep.json")), "/work/proj", root))
}

func TestParseSemgrepShipwiseMetadata(t *testing.T) {
	fs, err := parseSemgrep(readFixture(t, "guard-semgrep.json"), "/work/proj")
	if err != nil {
		t.Fatal(err)
	}
	type got struct {
		rule, file string
		line       int
		sev        engine.Severity
	}
	var gots []got
	for _, f := range fs {
		gots = append(gots, got{f.RuleID, f.Location.File, f.Location.Line, f.Severity})
		if strings.Contains(f.Title, ". ") || f.Risk == "" || !strings.Contains(f.Solution, "do not install") {
			t.Errorf("title/risk/solution: %+v", f)
		}
	}
	want := []got{
		{"guard/capability-credential-path", "exfil-ssh/index.js", 25, engine.SeverityHigh},
		{"guard/exfil-credential-to-network", "exfil-ssh/index.js", 30, engine.SeverityCritical},
		{"guard/capability-network", "exfil-ssh/index.js", 30, engine.SeverityLow},
		{"guard/capability-shell-exec", "shell-exec/index.js", 18, engine.SeverityHigh},
		{"guard/capability-eval", "shell-exec/index.js", 31, engine.SeverityHigh},
		{"guard/capability-install-script", "shell-exec/package.json", 9, engine.SeverityHigh},
	}
	if !slices.Equal(gots, want) {
		t.Fatalf("findings = %+v\nwant %+v", gots, want)
	}
	// Registry rules (no shipwise metadata) keep semgrep's own id and severity mapping.
	reg, err := parseSemgrep(readFixture(t, "semgrep.json"), root)
	if err != nil || len(reg) == 0 || strings.HasPrefix(reg[0].RuleID, "guard/") {
		t.Fatalf("registry findings changed: %+v %v", reg, err)
	}
}

func TestGuardTargets(t *testing.T) {
	root := t.TempDir()
	mkTree(t, root,
		"index.js", "src/server.ts", "tests/payload.js", "dist/bundle.min.js", "tool.py", "main.go",
		"package.json", "README.md", "SKILL.md",
		"node_modules/dep/index.js", ".git/hooks/x.js", ".venv/lib/x.py")
	if err := os.Symlink("/etc/hostname", filepath.Join(root, "link.js")); err != nil {
		t.Fatal(err)
	}
	got, err := guardTargets(root)
	if err != nil {
		t.Fatal(err)
	}
	var rel []string
	for _, p := range got {
		if !filepath.IsAbs(p) {
			t.Fatalf("target %q is not absolute (a name like -x.js would read as a flag)", p)
		}
		rel = append(rel, relPath(root, p))
	}
	want := []string{"dist/bundle.min.js", "index.js", "main.go", "package.json", "src/server.ts", "tests/payload.js", "tool.py"}
	if !slices.Equal(rel, want) {
		t.Fatalf("targets = %v, want %v", rel, want)
	}
}

func TestGuardSemgrepScan(t *testing.T) {
	root := t.TempDir()
	mkTree(t, root, recordedGuardTargets...)
	mkTree(t, root, "README.md", "node_modules/dep/index.js")

	var sawRules []string
	run := func(_ context.Context, c command) ([]byte, []byte, int, error) {
		// The rule pack must exist on disk while semgrep runs.
		for i, a := range c.args {
			if a == "--config" {
				entries, _ := os.ReadDir(c.args[i+1])
				for _, e := range entries {
					sawRules = append(sawRules, e.Name())
				}
			}
		}
		if slices.Contains(c.args, "p/default") || !slices.Contains(c.args, "--metrics=off") || c.dir != root {
			t.Errorf("argv %v dir %s", c.args, c.dir)
		}
		var targets []string
		for _, a := range c.args {
			if strings.HasPrefix(a, root) {
				targets = append(targets, relPath(root, a))
			}
		}
		if !slices.Equal(targets, recordedGuardTargets) {
			t.Errorf("targets %v", targets)
		}
		return guardRecording(t, root), nil, 0, nil
	}
	g := &GuardSemgrep{ensure: okEnsure, run: run}
	res := g.Scan(context.Background(), engine.Project{Root: root})
	if res.Tool != "guard-semgrep" || res.Status != engine.StatusFail || len(res.Findings) != 6 || res.Reason != "" {
		t.Fatalf("result = %+v", res)
	}
	if !slices.Equal(sawRules, []string{"guard-go.yaml", "guard-js.yaml", "guard-npm.yaml", "guard-py.yaml"}) {
		t.Fatalf("rule pack during the run: %v", sawRules)
	}
}

func TestGuardSemgrepStatuses(t *testing.T) {
	cases := []struct {
		name       string
		files      []string
		ensure     ensureFunc
		run        fakeRun
		recording  bool
		wantStatus engine.CheckStatus
		wantReason string
		wantN      int
	}{
		{"semgrep missing", recordedGuardTargets, func(context.Context, string) (string, error) { return "", errNoBuild },
			fakeRun{}, false, engine.StatusNotChecked, "pipx install semgrep", 0},
		{"bad config (exit 2)", recordedGuardTargets, okEnsure,
			fakeRun{code: 2, stderr: []byte("invalid rule")}, false, engine.StatusNotChecked, "code 2: invalid rule", 0},
		{"nothing to check", []string{"README.md"}, okEnsure,
			fakeRun{stdout: []byte(`{"results":[],"errors":[],"paths":{"scanned":[]}}`)}, false, engine.StatusNotChecked, "no JavaScript", 0},
		{"unreadable output", recordedGuardTargets, okEnsure,
			fakeRun{stdout: []byte("oops")}, false, engine.StatusNotChecked, "unreadable", 0},
		{"a file was not scanned and nothing found: not a pass", []string{"a.js"}, okEnsure,
			fakeRun{stdout: []byte(`{"results":[],"errors":[],"paths":{"scanned":[]}}`)}, false, engine.StatusNotChecked, "did not check 1 of 1 files: a.js", 0},
		{"findings, but one file was not scanned", append([]string{"extra.py"}, recordedGuardTargets...), okEnsure,
			fakeRun{}, true, engine.StatusFail, "did not check 1 of 6 files: extra.py", 6},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mkTree(t, root, tc.files...)
			r := tc.run
			if tc.recording {
				r.stdout = guardRecording(t, root)
			}
			res := (&GuardSemgrep{ensure: tc.ensure, run: r.run}).Scan(context.Background(), engine.Project{Root: root})
			if res.Status != tc.wantStatus || len(res.Findings) != tc.wantN || !strings.Contains(res.Reason, tc.wantReason) {
				t.Fatalf("result = %+v", res)
			}
			if tc.name == "nothing to check" && r.gotArgs != nil {
				t.Fatal("semgrep ran with nothing to check")
			}
		})
	}
}
