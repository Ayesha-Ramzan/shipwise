package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/mcp"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

func TestReportCommands(t *testing.T) {
	root := t.TempDir()
	f := finding(engine.SeverityHigh, 1)
	f.ID, f.Risk, f.Solution = "finding-1", "a concrete risk", "a concrete fix"
	scanners := []engine.Scanner{stub{name: "stub", res: engine.Result{Status: engine.StatusFail, Findings: []engine.Finding{f}}}}
	for _, tc := range []struct{ format, expected string }{
		{"html", "<!DOCTYPE html>"},
		{"markdown", "**Location** app.js:1"},
		{"sarif", `"version": "2.1.0"`},
	} {
		var out, errs bytes.Buffer
		code := scanCommand(t.Context(), "scan", "9.8.7", []string{"--format", tc.format, root}, scanners, &out, &errs)
		if code != ExitFindings || !strings.Contains(out.String(), tc.expected) || errs.Len() != 0 {
			t.Fatalf("%s: exit %d, stdout %q, stderr %q", tc.format, code, out.String(), errs.String())
		}
	}
	for _, id := range []string{f.ID, f.RuleID} {
		var out, errs bytes.Buffer
		code := Explain(t.Context(), []string{id, root}, scanners, &out, &errs)
		for _, part := range []string{f.Title, f.Risk, f.Solution} {
			if code != ExitOK || !strings.Contains(out.String(), part) || errs.Len() != 0 {
				t.Fatalf("explain %s: exit %d, stdout %q, stderr %q", id, code, out.String(), errs.String())
			}
		}
	}
}

func TestReviewChangedLines(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		argv := append([]string{"-C", root, "-c", "user.name=Test", "-c", "user.email=test@example.org", "-c", "commit.gpgSign=false"}, args...)
		if output, err := exec.CommandContext(t.Context(), "git", argv...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, output)
		}
	}
	git("init", "-q")
	write(t, filepath.Join(root, "app.js"), "first\nsecond\nthird\nfourth\n")
	git("add", "app.js")
	git("commit", "-qm", "initial")
	write(t, filepath.Join(root, "app.js"), "changed in index\nsecond\nthird\nfourth\n")
	git("add", "app.js")
	write(t, filepath.Join(root, "app.js"), "changed in index\nsecond\nchanged in working tree\nfourth\n")
	scanners := []engine.Scanner{stub{name: "stub", res: engine.Result{Status: engine.StatusFail, Findings: []engine.Finding{
		finding(engine.SeverityHigh, 1), finding(engine.SeverityHigh, 2), finding(engine.SeverityHigh, 3),
	}}}}
	var out, errs bytes.Buffer
	code := scanCommand(t.Context(), "review", "dev", []string{"--base", "HEAD", "--format", "json", root}, scanners, &out, &errs)
	var rep report.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || code != ExitFindings || errs.Len() != 0 {
		t.Fatalf("review: %v, exit %d, stderr %q", err, code, errs.String())
	}
	seen := map[int]bool{}
	for _, f := range rep.Findings {
		seen[f.Location.Line] = true
	}
	if len(seen) != 2 || !seen[1] || !seen[3] {
		t.Fatalf("review findings on lines %v", seen)
	}
	out.Reset()
	code = scanCommand(t.Context(), "review", "dev", []string{t.TempDir()}, scanners, &out, &errs)
	if code != ExitOK || !strings.Contains(out.String(), "Git working tree unavailable") {
		t.Fatalf("review outside Git: exit %d, stdout %q", code, out.String())
	}
}

func TestTestAndDeployCommands(t *testing.T) {
	root := t.TempDir()
	var out, errs bytes.Buffer
	if code := Main("dev", []string{"test", "--format", "json", root}, &out, &errs); code != ExitOK || !strings.Contains(out.String(), "no supported suite detected") {
		t.Fatalf("test: exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
	out.Reset()
	if code := Main("dev", []string{"deploy", root}, &out, &errs); code != ExitFindings || !strings.Contains(out.String(), "NO-GO") || !strings.Contains(out.String(), "Not checked") {
		t.Fatalf("deploy: exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
	write(t, filepath.Join(root, "Dockerfile"), "FROM alpine:3.21\nUSER 1000\nHEALTHCHECK CMD true\n")
	write(t, filepath.Join(root, ".dockerignore"), ".git\n")
	out.Reset()
	if code := Main("dev", []string{"deploy", root}, &out, &errs); code != ExitOK || !strings.Contains(out.String(), "Deploy readiness: GO") {
		t.Fatalf("deploy: exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
}

func TestMCPGuardConfigStaysInsideRoots(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	outsideScript := filepath.Join(outside, "server.js")
	write(t, outsideScript, "throw new Error('outside the configured root')")
	cfg := struct {
		Servers map[string]any `json:"mcpServers"`
	}{map[string]any{
		"npm":     map[string]any{"command": "npx", "args": []string{"-y", "example"}},
		"outside": map[string]any{"command": "node", "args": []string{outsideScript}},
	}}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, ".mcp.json"), string(data))
	if err := os.Mkdir(filepath.Join(root, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideScript, filepath.Join(root, ".cursor", "mcp.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	roots, err := mcp.NewRoots([]string{root})
	if err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code := runMCPGuard(context.Background(), roots, root, "", time.Second, &out, &errs)
	var rep report.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || code > ExitFindings || errs.Len() != 0 {
		t.Fatalf("Guard: %v, exit %d, stderr %q", err, code, errs.String())
	}
	if len(rep.GuardServers) != 2 || len(rep.Findings) == 0 || !strings.Contains(out.String(), "its script is unavailable inside the allowed roots") {
		t.Fatalf("missing server findings, grades or path refusal: %s", out.String())
	}
	if strings.Contains(out.String(), filepath.Base(outsideScript)) {
		t.Fatal("outside script was read or its path was disclosed")
	}
}

func TestGuardLockTracksToolChanges(t *testing.T) {
	root := t.TempDir()
	manifest := filepath.Join(root, "tools.json")
	write(t, manifest, `{"tools":[{"name":"read","description":"Read a document","inputSchema":{"type":"object","properties":{}}}]}`)
	var out, errs bytes.Buffer
	if code := Main("dev", []string{"guard", "lock", root}, &out, &errs); code != ExitOK {
		t.Fatalf("guard lock: exit %d, stderr %q", code, errs.String())
	}
	deps := testGuardDeps(t, t.TempDir())
	check := func(expected string, wantCode int) {
		t.Helper()
		out.Reset()
		errs.Reset()
		code := Guard(t.Context(), []string{"--format", "json", root}, deps, &out, &errs)
		var rep guardJSON
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil || code != wantCode {
			t.Fatalf("guard: %v, exit %d, stdout %q, stderr %q", err, code, out.String(), errs.String())
		}
		if actual := status(rep, "guard-lock"); actual != expected {
			t.Fatalf("guard-lock status %q, expected %q", actual, expected)
		}
		if expected == "fail" && len(rep.Findings) != 2 {
			t.Fatalf("expected both added tools in the report, got %+v", rep.Findings)
		}
	}
	write(t, manifest, `{"tools":[{"inputSchema":{"properties":{},"type":"object"},"description":"Read a document","name":"read"}]}`)
	check("pass", ExitOK)
	write(t, manifest, `{"tools":[{"name":"read","description":"Read a document","inputSchema":{"type":"object","properties":{}}},{"name":"alpha","inputSchema":{}},{"name":"beta","inputSchema":{}}]}`)
	check("fail", ExitFindings)
}
