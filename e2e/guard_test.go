//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func TestGuardFixtures(t *testing.T) {
	cases := []struct {
		folder string
		exit   int
		rule   string
	}{
		{"clean-server", 0, ""},
		{"shell-exec", 1, "guard/capability-shell-exec"},
		{"exfil-ssh", 1, "guard/exfil-credential-to-network"},
	}
	for _, tc := range cases {
		t.Run(tc.folder, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), tc.folder)
			if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "testdata", "guard", tc.folder))); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), binary, "guard", "--format", "json", "--timeout", "5s", dir)
			// The built-in rules must work even when Semgrep is unavailable.
			cmd.Env = append(os.Environ(), "SHIPWISE_USE_PATH_TOOLS=0")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			data, err := cmd.Output()
			code := 0
			var exitError *exec.ExitError
			if errors.As(err, &exitError) {
				code = exitError.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tc.exit {
				t.Fatalf("guard exit %d, want %d; stdout %s; stderr %s", code, tc.exit, data, &stderr)
			}
			var rep report
			if err := json.Unmarshal(data, &rep); err != nil {
				t.Fatal(err)
			}
			checkInvariants(t, rep, code)
			if tc.rule != "" && !slices.ContainsFunc(rep.Findings, func(f finding) bool { return f.RuleID == tc.rule }) {
				t.Fatalf("missing %s: %+v", tc.rule, rep.Findings)
			}
		})
	}
}
