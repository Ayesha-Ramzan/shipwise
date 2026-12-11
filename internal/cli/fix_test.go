package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/fixproof"
)

const (
	calcOK   = "package calc\n\nfunc Add(a, b int) int { return a + b }\n"
	calcTest = "package calc\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal(\"bad\") } }\n"
)

// fixRepo is a committed Go module with a passing test.
func fixRepo(t *testing.T) string {
	t.Helper()
	for _, bin := range []string{"git", "go"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skip(bin + " not on PATH")
		}
	}
	t.Setenv("GOFLAGS", "-mod=mod")
	t.Setenv("GOPROXY", "off")
	useGo(t) // fake go by default, the real toolchain with -tags slow
	root := t.TempDir()
	for name, content := range map[string]string{
		"go.mod": "module example.com/p\n\ngo 1.21\n", "calc/calc.go": calcOK, "calc/calc_test.go": calcTest,
	} {
		p := filepath.Join(root, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "init"}} {
		if out, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	return root
}

func writePatch(t *testing.T, newBody string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fix.diff")
	diff := "--- a/calc/calc.go\n+++ b/calc/calc.go\n@@ -1,3 +1,3 @@\n package calc\n \n-func Add(a, b int) int { return a + b }\n+" + newBody
	if err := os.WriteFile(p, []byte(diff), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// sqli is a finding at calc/calc.go that "goes away" once the stub sees the fixed code.
type sqliStub struct{}

func (sqliStub) Name() string                { return "stub" }
func (sqliStub) Applies(engine.Project) bool { return true }
func (sqliStub) Scan(_ context.Context, p engine.Project) engine.Result {
	b, _ := os.ReadFile(filepath.Join(p.Root, "calc", "calc.go"))
	if strings.Contains(string(b), "return a + b") {
		return engine.Result{Tool: "stub", Status: engine.StatusFail, Findings: []engine.Finding{{
			ID: "stub|calc", Tool: "stub", RuleID: "r1", Title: "unsafe add", Severity: engine.SeverityHigh,
			Category: engine.CategorySecurity, Location: engine.Location{File: "calc/calc.go", Line: 3},
		}}}
	}
	return engine.Result{Tool: "stub", Status: engine.StatusPass, Categories: []engine.Category{engine.CategorySecurity}}
}

func TestFix(t *testing.T) {
	cases := []struct {
		name     string
		body     string // replacement line for Add; "" = no patch flag
		args     []string
		stdin    string
		setup    func(t *testing.T, root string)
		code     int
		changed  bool
		inStdout []string
		inStderr string
	}{
		{
			name: "proven fix is kept and before/after shown", body: "func Add(a, b int) int { return b + a }\n",
			args: []string{"--yes", "--finding", "stub|calc"}, code: ExitOK, changed: true,
			inStdout: []string{"Proposed change (1 files)", "tests (go)", "pass", "1 fixed, 0 new", "Fix kept", "Before"},
		},
		{
			name: "confirmed at the prompt", body: "func Add(a, b int) int { return b + a }\n",
			stdin: "y\n", code: ExitOK, changed: true, inStdout: []string{"[y/N]", "Fix kept"},
		},
		{
			name: "declined at the prompt", body: "func Add(a, b int) int { return b + a }\n",
			stdin: "n\n", code: ExitNotKept, inStdout: []string{"Not applied. Nothing was changed."},
		},
		{
			name: "EOF at the prompt is no", body: "func Add(a, b int) int { return b + a }\n",
			code: ExitNotKept, inStdout: []string{"Not applied"},
		},
		{
			name: "failing tests are reverted", body: "func Add(a, b int) int { return a * b }\n",
			args: []string{"--yes"}, code: ExitNotKept,
			inStdout: []string{"tests (go)", "fail", "Not proven", "Fix reverted: your files are exactly as they were before."},
		},
		{
			name: "dirty file is refused", body: "func Add(a, b int) int { return b + a }\n",
			args: []string{"--yes"},
			// Uncommitted work below the patched lines: the patch still applies, but must not be
			// mixed into the user's unsaved edit.
			setup: func(t *testing.T, root string) {
				os.WriteFile(filepath.Join(root, "calc", "calc.go"), []byte(calcOK+"// wip\n"), 0o644)
			},
			code: ExitUsage, inStderr: "uncommitted changes",
		},
		{
			name: "unknown finding", body: "func Add(a, b int) int { return b + a }\n",
			args: []string{"--yes", "--finding", "nope"}, code: ExitUsage, inStderr: "not in the current scan",
		},
		{name: "finding without patch", args: []string{"--finding", "stub|calc"}, code: ExitUsage, inStderr: "knows no automatic fix"},
		{name: "nothing to do", code: ExitUsage, inStderr: "nothing to do"},
		{name: "quick and deep", args: []string{"--quick", "--deep"}, code: ExitUsage, inStderr: "cannot be combined"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := fixRepo(t)
			journalDir = t.TempDir()
			t.Cleanup(func() { journalDir = "" })
			if c.setup != nil {
				c.setup(t, root)
			}
			before, _ := os.ReadFile(filepath.Join(root, "calc", "calc.go"))
			args := append([]string{}, c.args...)
			if c.body != "" {
				args = append(args, "--patch", writePatch(t, c.body))
			}
			args = append(args, root)
			var out, errb bytes.Buffer
			code := Fix(context.Background(), args, []engine.Scanner{sqliStub{}}, strings.NewReader(c.stdin), &out, &errb)
			if code != c.code {
				t.Fatalf("exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, c.code, out.String(), errb.String())
			}
			for _, s := range c.inStdout {
				if !strings.Contains(out.String(), s) {
					t.Errorf("stdout missing %q:\n%s", s, out.String())
				}
			}
			if !strings.Contains(errb.String(), c.inStderr) {
				t.Errorf("stderr missing %q: %s", c.inStderr, errb.String())
			}
			after, _ := os.ReadFile(filepath.Join(root, "calc", "calc.go"))
			if changed := !bytes.Equal(before, after); changed != c.changed {
				t.Fatalf("calc.go changed = %v, want %v", changed, c.changed)
			}
		})
	}
}

func TestFixRecover(t *testing.T) {
	root := fixRepo(t)
	journalDir = t.TempDir()
	t.Cleanup(func() { journalDir = "" })
	// Simulate a crash: Apply succeeded, the process died before Commit/Restore.
	patch, _ := os.ReadFile(writePatch(t, "func Add(a, b int) int { return 0 }\n"))
	if _, err := fixproof.Apply(context.Background(), root, patch, fixproof.ApplyOptions{JournalDir: journalDir}); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := Fix(context.Background(), []string{"--yes", "--patch", writePatch(t, "x\n"), root}, nil, strings.NewReader(""), &out, &errb); code != ExitUsage || !strings.Contains(errb.String(), "--recover") {
		t.Fatalf("pending journal: exit %d, stderr %s", code, errb.String())
	}
	out.Reset()
	if code := Fix(context.Background(), []string{"--recover", root}, nil, strings.NewReader(""), &out, &errb); code != ExitOK || !strings.Contains(out.String(), "Recovered") {
		t.Fatalf("recover: exit %d, stdout %s", code, out.String())
	}
	if b, _ := os.ReadFile(filepath.Join(root, "calc", "calc.go")); string(b) != calcOK {
		t.Fatalf("calc.go after recover = %q", b)
	}
	out.Reset()
	Fix(context.Background(), []string{"--recover", root}, nil, strings.NewReader(""), &out, &errb)
	if !strings.Contains(out.String(), "Nothing to recover") {
		t.Fatalf("second recover: %s", out.String())
	}
}
