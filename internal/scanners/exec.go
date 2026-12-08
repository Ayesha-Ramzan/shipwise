// Package scanners wraps external scanners as engine.Scanner implementations. Each wrapper gets its
// binary from internal/toolchain, runs it with an argv (never a shell), and turns its JSON output
// into engine.Findings. A tool that is missing or fails yields StatusNotChecked with the reason.
package scanners

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/toolchain"
)

// ensureFunc resolves a pinned tool to a verified executable (toolchain.Ensure in production).
type ensureFunc func(ctx context.Context, tool string) (string, error)

// runFunc runs bin with args. err is set only when the process could not run to an exit status
// (not found, killed, context cancelled); a non-zero exit is reported in exitCode.
type runFunc func(ctx context.Context, bin string, args, env []string) (stdout, stderr []byte, exitCode int, err error)

// maxStderr bounds how much tool stderr is kept for the not-checked reason.
const maxStderr = 400

func runArgv(ctx context.Context, bin string, args, env []string) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() != nil {
		return out.Bytes(), errb.Bytes(), -1, ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if !ee.Exited() { // killed by a signal: a crash, not an answer
			return out.Bytes(), errb.Bytes(), -1, err
		}
		return out.Bytes(), errb.Bytes(), ee.ExitCode(), nil
	}
	if err != nil {
		return out.Bytes(), errb.Bytes(), -1, err
	}
	return out.Bytes(), errb.Bytes(), 0, nil
}

func defaultEnsure(ctx context.Context, tool string) (string, error) {
	return toolchain.Ensure(ctx, tool)
}

func notChecked(tool, format string, a ...any) engine.Result {
	return engine.Result{Tool: tool, Status: engine.StatusNotChecked, Reason: fmt.Sprintf(format, a...)}
}

// done turns parsed findings into a Result; zero findings from a run that completed is a pass.
func done(tool string, findings []engine.Finding) engine.Result {
	status := engine.StatusPass
	if len(findings) > 0 {
		status = engine.StatusFail
	}
	if findings == nil {
		findings = []engine.Finding{}
	}
	return engine.Result{Tool: tool, Status: status, Findings: findings}
}

// stderrTail keeps the end of a tool's stderr, where the error usually is, for the reason text.
func stderrTail(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > maxStderr {
		s = "…" + s[len(s)-maxStderr:]
	}
	if s == "" {
		return "no error output"
	}
	return s
}

// absRoot makes the scan root absolute and requires it to be an existing directory. Absolute means
// the argument starts with "/", so a directory named like "--flag" cannot be parsed as an option.
// The existence check matters for honesty: a tool given a missing path may report zero findings,
// which would turn "scanned nothing" into a pass.
func absRoot(root string) (string, error) {
	if root == "" {
		root = "."
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a directory", abs)
	}
	return abs, nil
}

// relPath reports a tool's path relative to the scan root, falling back to the path as given.
func relPath(root, p string) string {
	if p == "" {
		return p
	}
	if filepath.IsAbs(p) {
		if r, err := filepath.Rel(root, p); err == nil && !strings.HasPrefix(r, "..") {
			return filepath.ToSlash(r)
		}
	}
	return filepath.ToSlash(p)
}
