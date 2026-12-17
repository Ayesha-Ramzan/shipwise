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
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/toolchain"
)

// ensureFunc resolves a pinned tool to a verified executable (toolchain.Ensure in production).
type ensureFunc func(ctx context.Context, tool string) (string, error)

// command is one tool invocation: an argv, extra environment, and the working directory.
type command struct {
	bin  string
	args []string
	env  []string // appended to the inherited environment
	dir  string   // "" = inherit
}

// runFunc runs a command. err is set only when the process could not run to an exit status
// (not found, killed, context cancelled); a non-zero exit is reported in exitCode.
type runFunc func(ctx context.Context, c command) (stdout, stderr []byte, exitCode int, err error)

// maxStderr bounds how much tool stderr is kept for the not-checked reason.
const (
	maxStderr        = 400
	maxScannerOutput = 16 << 20
)

type boundedOutput struct {
	buffer   bytes.Buffer
	limit    int
	overflow bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	n := min(len(p), b.limit-b.buffer.Len())
	_, _ = b.buffer.Write(p[:n])
	b.overflow = b.overflow || n < len(p)
	return len(p), nil
}

func runArgv(ctx context.Context, c command) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, c.bin, c.args...)
	cmd.Env = append(os.Environ(), c.env...)
	cmd.Dir = c.dir
	cmd.WaitDelay = 2 * time.Second
	out := boundedOutput{limit: maxScannerOutput}
	errb := boundedOutput{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() != nil {
		return out.buffer.Bytes(), errb.buffer.Bytes(), -1, ctx.Err()
	}
	if out.overflow || errb.overflow {
		return nil, nil, -1, errors.New("scanner output exceeded its size limit")
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if !ee.Exited() { // killed by a signal: a crash, not an answer
			return out.buffer.Bytes(), errb.buffer.Bytes(), -1, err
		}
		return out.buffer.Bytes(), errb.buffer.Bytes(), ee.ExitCode(), nil
	}
	if err != nil {
		return out.buffer.Bytes(), errb.buffer.Bytes(), -1, err
	}
	return out.buffer.Bytes(), errb.buffer.Bytes(), 0, nil
}

func defaultEnsure(ctx context.Context, tool string) (string, error) {
	return toolchain.Ensure(ctx, tool)
}

func notChecked(tool, format string, a ...any) engine.Result {
	return engine.Result{Tool: tool, Status: engine.StatusNotChecked, Reason: fmt.Sprintf(format, a...)}
}

// done turns parsed findings into a Result; zero findings from a run that completed is a pass.
// areas are the score areas the check covers, so a clean run still counts toward them.
func done(tool string, findings []engine.Finding, areas ...engine.Category) engine.Result {
	status := engine.StatusPass
	if len(findings) > 0 {
		status = engine.StatusFail
	}
	if findings == nil {
		findings = []engine.Finding{}
	}
	return engine.Result{Tool: tool, Status: status, Findings: findings, Categories: areas}
}

func hasLanguage(p engine.Project, lang string) bool {
	for _, l := range p.Languages {
		if l == lang {
			return true
		}
	}
	return false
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
