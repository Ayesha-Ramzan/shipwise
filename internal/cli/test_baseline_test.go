package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/fixproof"
)

const validGoBaselineTest = "package p\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 {\n\t\tt.Fatalf(\"Add(1, 2) != 3\")\n\t}\n}\n"

func withBaselineHooks(t *testing.T, lookPath func(string) (string, error), runAgent func(context.Context, string, []string, time.Duration) fixproof.RunResult) {
	t.Helper()
	old := baselineHooks
	oldJournalDir := journalDir
	journalDir = t.TempDir()
	baselineHooks.lookPath = lookPath
	baselineHooks.runAgent = runAgent
	t.Cleanup(func() {
		baselineHooks = old
		journalDir = oldJournalDir
	})
}

func allowAgents(names ...string) func(string) (string, error) {
	return func(bin string) (string, error) {
		if slicesContains(names, bin) {
			return "/fake/" + bin, nil
		}
		return "", exec.ErrNotFound
	}
}

func slicesContains(items []string, want string) bool {
	for _, s := range items {
		if s == want {
			return true
		}
	}
	return false
}

func baselineFixture(t *testing.T, calcBody string) string {
	t.Helper()
	root := t.TempDir()
	write(t, filepath.Join(root, "go.mod"), "module example.com/p\n\ngo 1.22\n")
	write(t, filepath.Join(root, "calc.go"), "package p\n\nfunc Add(a, b int) int { "+calcBody+" }\n")
	write(t, filepath.Join(root, "app.js"), "const app = express();\napp.get(\"/api/health\", (req, res) => res.send(\"ok\"));\n")
	write(t, filepath.Join(root, "app", "page.jsx"), "export default function Home() { return <main>hi</main>; }\n")
	return root
}

func TestBaselineWritesPassingTests(t *testing.T) {
	useGo(t)
	root := baselineFixture(t, "return a + b")
	var promptSeen string
	withBaselineHooks(t,
		allowAgents("claude"),
		func(_ context.Context, dir string, argv []string, _ time.Duration) fixproof.RunResult {
			if len(argv) < 2 || argv[0] != "claude" || argv[1] != "-p" {
				t.Fatalf("agent argv = %v", argv)
			}
			promptSeen = argv[len(argv)-1]
			if err := os.WriteFile(filepath.Join(dir, "calc_test.go"), []byte(validGoBaselineTest), 0o644); err != nil {
				t.Fatal(err)
			}
			return fixproof.RunResult{Exit: 0, Output: []byte("wrote calc_test.go")}
		},
	)
	var out, errs bytes.Buffer
	code := Main("dev", []string{"test", "--baseline", "--yes", "--format", "json", root}, &out, &errs)
	if code != ExitOK || errs.Len() != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
	for _, want := range []string{"GET /api/health (app.js:2)", "frontend pages", "/ (app/page.jsx)", "Do not install packages"} {
		if !strings.Contains(promptSeen, want) {
			t.Errorf("prompt lacks %q:\n%s", want, promptSeen)
		}
	}
	var got struct {
		Tests    []fixproof.Step `json:"tests"`
		Baseline *struct {
			Status string `json:"status"`
			Agent  string `json:"agent"`
			Routes []struct {
				Method string `json:"method"`
				Path   string `json:"path"`
			} `json:"routes"`
			Pages []struct {
				Path string `json:"path"`
				File string `json:"file"`
			} `json:"pages"`
			Files []string `json:"files"`
		} `json:"baseline"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if got.Baseline == nil || got.Baseline.Status != "pass" || got.Baseline.Agent != "claude" {
		t.Fatalf("baseline = %+v", got.Baseline)
	}
	if len(got.Baseline.Routes) != 1 || got.Baseline.Routes[0].Method != "GET" || got.Baseline.Routes[0].Path != "/api/health" {
		t.Fatalf("routes = %+v", got.Baseline.Routes)
	}
	if len(got.Baseline.Pages) != 1 || got.Baseline.Pages[0].Path != "/" || got.Baseline.Pages[0].File != "app/page.jsx" {
		t.Fatalf("pages = %+v", got.Baseline.Pages)
	}
	if len(got.Baseline.Files) != 1 || got.Baseline.Files[0] != "calc_test.go" {
		t.Fatalf("files = %v", got.Baseline.Files)
	}
	if len(got.Tests) == 0 {
		t.Fatal("no tests steps reported")
	}
	for _, s := range got.Tests {
		if s.Status != "pass" {
			t.Fatalf("step %s = %s (%s), want pass", s.Name, s.Status, s.Reason)
		}
	}
	data, err := os.ReadFile(filepath.Join(root, "calc_test.go"))
	if err != nil || string(data) != validGoBaselineTest {
		t.Fatalf("written test = %q, %v", data, err)
	}
}

func TestBaselineRejectsFailingTests(t *testing.T) {
	useGo(t)
	root := baselineFixture(t, "return a - b")
	withBaselineHooks(t,
		allowAgents("claude"),
		func(_ context.Context, dir string, _ []string, _ time.Duration) fixproof.RunResult {
			if err := os.WriteFile(filepath.Join(dir, "calc_test.go"), []byte(validGoBaselineTest), 0o644); err != nil {
				t.Fatal(err)
			}
			return fixproof.RunResult{Exit: 0}
		},
	)
	var out, errs bytes.Buffer
	code := Main("dev", []string{"test", "--baseline", "--yes", root}, &out, &errs)
	if code != ExitFindings {
		t.Fatalf("exit %d, want %d; stdout %q, stderr %q", code, ExitFindings, out.String(), errs.String())
	}
	if !strings.Contains(out.String(), "Baseline tests: fail") || !strings.Contains(out.String(), "did not run and pass") {
		t.Fatalf("stdout = %q", out.String())
	}
	if _, err := os.Stat(filepath.Join(root, "calc_test.go")); !os.IsNotExist(err) {
		t.Fatalf("failing baseline test was written: %v", err)
	}
}

func TestBaselineRejectsNonTestChanges(t *testing.T) {
	useGo(t)
	root := baselineFixture(t, "return a + b")
	origCalc, err := os.ReadFile(filepath.Join(root, "calc.go"))
	if err != nil {
		t.Fatal(err)
	}
	withBaselineHooks(t,
		allowAgents("claude"),
		func(_ context.Context, dir string, _ []string, _ time.Duration) fixproof.RunResult {
			if err := os.WriteFile(filepath.Join(dir, "calc_test.go"), []byte(validGoBaselineTest), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "calc.go"), append(origCalc, []byte("// agent edit\n")...), 0o644); err != nil {
				t.Fatal(err)
			}
			return fixproof.RunResult{Exit: 0}
		},
	)
	var out, errs bytes.Buffer
	code := Main("dev", []string{"test", "--baseline", "--yes", root}, &out, &errs)
	if code != ExitFindings || !strings.Contains(out.String(), "non-test file calc.go") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
	if _, err := os.Stat(filepath.Join(root, "calc_test.go")); !os.IsNotExist(err) {
		t.Fatalf("test file was written despite rejected change: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(root, "calc.go"))
	if string(got) != string(origCalc) {
		t.Fatalf("calc.go changed:\n%s", got)
	}
}

func TestBaselineAgentFailure(t *testing.T) {
	useGo(t)
	root := baselineFixture(t, "return a + b")
	withBaselineHooks(t,
		allowAgents("claude"),
		func(context.Context, string, []string, time.Duration) fixproof.RunResult {
			return fixproof.RunResult{Exit: 2, Output: []byte("agent crash detail")}
		},
	)
	var out, errs bytes.Buffer
	code := Main("dev", []string{"test", "--baseline", "--yes", root}, &out, &errs)
	if code != ExitFindings {
		t.Fatalf("exit %d, want %d; stdout %q, stderr %q", code, ExitFindings, out.String(), errs.String())
	}
	for _, want := range []string{"Baseline tests: fail", "agent claude exited with code 2", "agent crash detail"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout lacks %q:\n%s", want, out.String())
		}
	}
	if _, err := os.Stat(filepath.Join(root, "calc_test.go")); !os.IsNotExist(err) {
		t.Fatalf("test file was written despite agent failure: %v", err)
	}
}

func TestBaselineConsent(t *testing.T) {
	useGo(t)
	root := baselineFixture(t, "return a + b")
	called := false
	withBaselineHooks(t,
		allowAgents("claude"),
		func(_ context.Context, dir string, _ []string, _ time.Duration) fixproof.RunResult {
			called = true
			if err := os.WriteFile(filepath.Join(dir, "calc_test.go"), []byte(validGoBaselineTest), 0o644); err != nil {
				t.Fatal(err)
			}
			return fixproof.RunResult{Exit: 0}
		},
	)
	var out, errs bytes.Buffer
	code := Test(context.Background(), []string{"--baseline", root}, strings.NewReader("n\n"), &out, &errs)
	if code != ExitFindings || called {
		t.Fatalf("declined: exit %d, agent called %v, stdout %q, stderr %q", code, called, out.String(), errs.String())
	}
	if !strings.Contains(out.String(), "Run the baseline agent?") || !strings.Contains(out.String(), "declined; nothing was changed") {
		t.Fatalf("declined stdout = %q", out.String())
	}
	if _, err := os.Stat(filepath.Join(root, "calc_test.go")); !os.IsNotExist(err) {
		t.Fatalf("test file was written after declining: %v", err)
	}

	out.Reset()
	errs.Reset()
	code = Test(context.Background(), []string{"--baseline", root}, strings.NewReader("y\n"), &out, &errs)
	if code != ExitOK || !called || errs.Len() != 0 {
		t.Fatalf("accepted: exit %d, called %v, stdout %q, stderr %q", code, called, out.String(), errs.String())
	}
	for _, want := range []string{"Baseline tests: pass", "files: calc_test.go", "tests (go)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("accepted stdout lacks %q:\n%s", want, out.String())
		}
	}
	if _, err := os.Stat(filepath.Join(root, "calc_test.go")); err != nil {
		t.Fatalf("passing test file missing: %v", err)
	}
}

func TestBaselineExistingTestsSkipAgent(t *testing.T) {
	useGo(t)
	root := baselineFixture(t, "return a + b")
	if err := os.WriteFile(filepath.Join(root, "calc_test.go"), []byte(validGoBaselineTest), 0o644); err != nil {
		t.Fatal(err)
	}
	withBaselineHooks(t,
		allowAgents("claude"),
		func(context.Context, string, []string, time.Duration) fixproof.RunResult {
			t.Fatal("agent must not run when tests already exist")
			return fixproof.RunResult{}
		},
	)
	var out, errs bytes.Buffer
	code := Main("dev", []string{"test", "--baseline", "--yes", "--format", "json", root}, &out, &errs)
	if code != ExitOK || errs.Len() != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
	var got struct {
		Tests    []fixproof.Step `json:"tests"`
		Baseline json.RawMessage `json:"baseline"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Baseline) != 0 {
		t.Fatalf("baseline field present with existing tests: %s", got.Baseline)
	}
	if len(got.Tests) == 0 || got.Tests[0].Status != "pass" {
		t.Fatalf("tests = %+v", got.Tests)
	}
}

func TestBaselineSkipsBlockedSuite(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "package.json"), `{"scripts":{"test":"node --test"},"dependencies":{"example":"1.0.0"}}`)
	write(t, filepath.Join(root, "app.js"), "app.get('/health', handler);")
	withBaselineHooks(t, allowAgents("claude"),
		func(context.Context, string, []string, time.Duration) fixproof.RunResult {
			t.Fatal("baseline must not run while an existing suite is blocked")
			return fixproof.RunResult{}
		})
	var out, errs bytes.Buffer
	code := Main("dev", []string{"test", "--baseline", "--yes", "--format", "json", root}, &out, &errs)
	if code != ExitOK || !strings.Contains(out.String(), "node_modules missing") ||
		!strings.Contains(out.String(), "existing test coverage could not be determined") {
		t.Fatalf("exit %d, stdout %s, stderr %s", code, out.String(), errs.String())
	}
}

func TestBaselineRequiresEvidenceOfPassingTests(t *testing.T) {
	for _, bin := range []string{"npm", "node"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is unavailable", bin)
		}
	}
	root := t.TempDir()
	write(t, filepath.Join(root, "package.json"), `{"name":"baseline-smoke"}`)
	write(t, filepath.Join(root, "app.js"), "const app = express();\napp.get('/health', handler);")
	withBaselineHooks(t, allowAgents("claude"),
		func(_ context.Context, dir string, _ []string, _ time.Duration) fixproof.RunResult {
			write(t, filepath.Join(dir, "app.test.js"), "require('node:test')('example', () => {});\n")
			write(t, filepath.Join(dir, "package.json"), `{"name":"baseline-smoke","scripts":{"test":"node -e 'process.exit(0)'"}}`)
			return fixproof.RunResult{}
		})
	var out, errs bytes.Buffer
	code := Main("dev", []string{"test", "--baseline", "--yes", root}, &out, &errs)
	if code != ExitFindings || !strings.Contains(out.String(), "no passing test cases were reported") {
		t.Fatalf("exit %d, stdout %s, stderr %s", code, out.String(), errs.String())
	}
	if _, err := os.Stat(filepath.Join(root, "app.test.js")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("baseline wrote tests despite ambiguous proof: %v", err)
	}
}

func TestBaselineRejectsChangedProjectInputs(t *testing.T) {
	useGo(t)
	root := baselineFixture(t, "return a + b")
	withBaselineHooks(t, allowAgents("claude"),
		func(_ context.Context, dir string, _ []string, _ time.Duration) fixproof.RunResult {
			write(t, filepath.Join(dir, "calc_test.go"), validGoBaselineTest)
			write(t, filepath.Join(root, "calc.go"), "package p\nfunc Add(a, b int) int { return a }\n")
			return fixproof.RunResult{}
		})
	var out, errs bytes.Buffer
	code := Main("dev", []string{"test", "--baseline", "--yes", root}, &out, &errs)
	if code != ExitFindings || !strings.Contains(out.String(), "project changed during verification") {
		t.Fatalf("exit %d, stdout %s, stderr %s", code, out.String(), errs.String())
	}
	if _, err := os.Stat(filepath.Join(root, "calc_test.go")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("baseline wrote tests despite the changed input: %v", err)
	}
}

func TestBaselineNoAgentOrRoutes(t *testing.T) {
	useGo(t)
	t.Run("no agent on PATH", func(t *testing.T) {
		root := baselineFixture(t, "return a + b")
		withBaselineHooks(t,
			func(string) (string, error) { return "", errors.New("missing") },
			func(context.Context, string, []string, time.Duration) fixproof.RunResult {
				t.Fatal("agent must not run without a CLI")
				return fixproof.RunResult{}
			},
		)
		var out, errs bytes.Buffer
		code := Main("dev", []string{"test", "--baseline", "--yes", root}, &out, &errs)
		if code != ExitUsage || !strings.Contains(errs.String(), "no supported coding agent CLI found on PATH") {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
		}
	})
	t.Run("unknown --agent", func(t *testing.T) {
		var out, errs bytes.Buffer
		code := Main("dev", []string{"test", "--baseline", "--agent", "nope", t.TempDir()}, &out, &errs)
		if code != ExitUsage || !strings.Contains(errs.String(), `unknown --agent "nope"`) {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
		}
	})
	t.Run("no routes or pages", func(t *testing.T) {
		root := t.TempDir()
		write(t, filepath.Join(root, "go.mod"), "module example.com/p\n")
		write(t, filepath.Join(root, "calc.go"), "package p\n\nfunc Add(a, b int) int { return a + b }\n")
		withBaselineHooks(t,
			allowAgents("claude"),
			func(context.Context, string, []string, time.Duration) fixproof.RunResult {
				t.Fatal("agent must not run without routes or pages")
				return fixproof.RunResult{}
			},
		)
		var out, errs bytes.Buffer
		code := Main("dev", []string{"test", "--baseline", "--yes", "--format", "json", root}, &out, &errs)
		if code != ExitOK || errs.Len() != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
		}
		var got struct {
			Baseline *baselineReport `json:"baseline"`
		}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Baseline == nil || got.Baseline.Status != "not_checked" || !strings.Contains(got.Baseline.Reason, "no routes or pages found to test") {
			t.Fatalf("baseline = %+v", got.Baseline)
		}
	})
}
