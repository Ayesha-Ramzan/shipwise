package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

type lineSpan struct{ start, count int }

var hunkLines = regexp.MustCompile(`(?m)^@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,([0-9]+))? @@`)

func reviewResults(ctx context.Context, p engine.Project, scanners []engine.Scanner, timeout time.Duration, base string) []engine.Result {
	prepareCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	changed, err := changedLines(prepareCtx, p.Root, base)
	if err != nil {
		return []engine.Result{{Tool: "git diff", Status: engine.StatusNotChecked, Reason: err.Error()}}
	}
	if len(changed) == 0 {
		return []engine.Result{{Tool: "git diff", Status: engine.StatusNotChecked, Reason: "no added or modified lines in tracked files"}}
	}
	reviewScanners := make([]engine.Scanner, 0, len(scanners))
	for _, scanner := range scanners {
		reviewScanners = append(reviewScanners, reviewScanner{Scanner: scanner, lines: changed})
	}
	return engine.RunWithTimeout(ctx, p, reviewScanners, timeout)
}

type reviewScanner struct {
	engine.Scanner
	lines map[string][]lineSpan
}

func (s reviewScanner) Scan(ctx context.Context, project engine.Project) engine.Result {
	r := s.Scanner.Scan(ctx, project)
	original := r.Findings
	r.Findings = make([]engine.Finding, 0, len(original))
	for _, f := range original {
		file := f.Location.File
		if filepath.IsAbs(file) {
			relative, err := filepath.Rel(project.Root, file)
			if err != nil {
				continue
			}
			file = relative
		}
		file = filepath.ToSlash(filepath.Clean(file))
		for _, span := range s.lines[file] {
			if f.Location.Line >= span.start && f.Location.Line-span.start < span.count {
				f.Location.File = file
				r.Findings = append(r.Findings, f)
				break
			}
		}
	}
	if r.Status == engine.StatusFail && len(original) != 0 && len(r.Findings) == 0 {
		r.Status = engine.StatusPass
	}
	return r
}

// Use NUL-delimited filenames for arbitrary Git paths. Read each file's hunk headers
// separately so filenames are never reconstructed from Git's quoted patch headers.
func changedLines(ctx context.Context, root, base string) (map[string][]lineSpan, error) {
	git := func(args ...string) ([]byte, error) {
		argv := append([]string{"-C", root, "-c", "core.fsmonitor=false", "--literal-pathspecs"}, args...)
		cmd := exec.CommandContext(ctx, "git", argv...)
		cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
		return cmd.Output()
	}
	inside, err := git("rev-parse", "--is-inside-work-tree")
	if err != nil || strings.TrimSpace(string(inside)) != "true" {
		return nil, fmt.Errorf("Git working tree unavailable")
	}
	hash, err := git("rev-parse", "--verify", "--end-of-options", base+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("cannot resolve base %q to a commit", base)
	}
	diff := []string{"diff", "--no-ext-diff", "--no-textconv", "--relative", "--no-renames", "--diff-filter=AMT", strings.TrimSpace(string(hash))}
	files, err := git(append(slices.Clone(diff), "--name-only", "-z", "--", ".")...)
	if err != nil {
		return nil, fmt.Errorf("cannot list changed files: %w", err)
	}
	changed := map[string][]lineSpan{}
	for _, file := range strings.Split(strings.TrimSuffix(string(files), "\x00"), "\x00") {
		if file == "" {
			continue
		}
		patch, err := git(append(slices.Clone(diff), "--unified=0", "--no-color", "--", file)...)
		if err != nil {
			return nil, fmt.Errorf("cannot read changed lines of %q: %w", file, err)
		}
		for _, h := range hunkLines.FindAllSubmatch(patch, -1) {
			start, startErr := strconv.Atoi(string(h[1]))
			count, countErr := 1, error(nil)
			if len(h[2]) > 0 {
				count, countErr = strconv.Atoi(string(h[2]))
			}
			if startErr == nil && countErr == nil && count > 0 {
				changed[file] = append(changed[file], lineSpan{start, count})
			}
		}
	}
	return changed, nil
}
