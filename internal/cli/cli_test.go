package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func TestDispatch(t *testing.T) {
	cases := []struct {
		args     []string
		code     int
		inStdout string
		inStderr string
	}{
		{[]string{"version"}, 0, "shipwise dev", ""},
		{[]string{"help"}, 0, "Usage:", ""},
		{nil, 2, "", "Usage:"},
		{[]string{"nope"}, 2, "", `unknown command "nope"`},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		code := Main("dev", c.args, &out, &errb)
		if code != c.code || !strings.Contains(out.String(), c.inStdout) || !strings.Contains(errb.String(), c.inStderr) {
			t.Errorf("Main(%v) = %d, stdout %q, stderr %q", c.args, code, out.String(), errb.String())
		}
	}
}

type stub struct {
	name string
	res  engine.Result
	wait bool // block until ctx is done
}

func (s stub) Name() string                { return s.name }
func (s stub) Applies(engine.Project) bool { return true }
func (s stub) Scan(ctx context.Context, _ engine.Project) engine.Result {
	if s.wait {
		<-ctx.Done()
	}
	return s.res
}

func finding(sev engine.Severity, line int) engine.Finding {
	return engine.Finding{Tool: "stub", RuleID: "r", Title: "problem", Severity: sev,
		Category: engine.CategorySecurity, Location: engine.Location{File: "app.js", Line: line}}
}

func TestScan(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	notADir := filepath.Join(dir, "go.mod")

	cases := []struct {
		name     string
		args     []string
		scanners []engine.Scanner
		code     int
		inStdout []string
		inStderr string
	}{
		{
			name: "no scanners: everything not checked, no score",
			args: []string{dir}, code: 0,
			inStdout: []string{"languages go", "0 ran of 0 registered", "Score: not available", "everything — no scanners"},
		},
		{
			name:     "high finding exits 1",
			args:     []string{dir},
			scanners: []engine.Scanner{stub{name: "s", res: engine.Result{Status: engine.StatusFail, Findings: []engine.Finding{finding(engine.SeverityHigh, 1)}}}},
			code:     1,
			inStdout: []string{"[high] app.js:1  problem", "Score: 0/100", "Findings: 1"},
		},
		{
			name: "duplicate findings merged, medium exits 0",
			args: []string{dir},
			scanners: []engine.Scanner{
				stub{name: "a", res: engine.Result{Status: engine.StatusFail, Findings: []engine.Finding{finding(engine.SeverityLow, 2)}}},
				stub{name: "b", res: engine.Result{Status: engine.StatusFail, Findings: []engine.Finding{finding(engine.SeverityMedium, 2)}}},
				stub{name: "c", res: engine.Result{Status: engine.StatusPass}},
			},
			code:     0,
			inStdout: []string{"Findings: 1", "[medium] app.js:2", "Score: 33/100"},
		},
		{
			name: "timeout is not checked, never pass",
			args: []string{"--timeout", "20ms", dir},
			scanners: []engine.Scanner{
				stub{name: "slow", wait: true, res: engine.Result{Status: engine.StatusPass}},
				stub{name: "ok", res: engine.Result{Status: engine.StatusPass}},
			},
			code:     0,
			inStdout: []string{"1 pass, 0 fail, 1 not checked", "Score: 50/100", "- slow: timed out"},
		},
		{name: "missing path", args: []string{filepath.Join(dir, "nope")}, code: 2, inStderr: "not a readable directory"},
		{name: "file path", args: []string{notADir}, code: 2, inStderr: "not a readable directory"},
		{name: "two paths", args: []string{dir, dir}, code: 2, inStderr: "at most one path"},
		{name: "bad timeout", args: []string{"--timeout", "0s", dir}, code: 2, inStderr: "must be positive"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var out, errb bytes.Buffer
			code := Scan(ctx, c.args, c.scanners, &out, &errb)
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
		})
	}
}
