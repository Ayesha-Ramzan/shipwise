package cli

import (
	"context"
	"fmt"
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
	gitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	changed, err := changedLines(gitCtx, p.Root, base)
	if err != nil {
		return []engine.Result{{Tool: "git diff", Status: engine.StatusNotChecked, Reason: err.Error()}}
	}
	if len(changed) == 0 {
		return []engine.Result{{Tool: "git diff", Status: engine.StatusNotChecked, Reason: "no added or modified lines in tracked files"}}
	}
	results := engine.RunWithTimeout(ctx, p, scanners, timeout)
	for i := range results {
		r := &results[i]
		hadFindings := len(r.Findings) > 0
		r.Findings = slices.DeleteFunc(slices.Clone(r.Findings), func(f engine.Finding) bool {
			file := f.Location.File
			if filepath.IsAbs(file) {
				rel, err := filepath.Rel(p.Root, file)
				if err != nil {
					return true
				}
				file = rel
			}
			for _, span := range changed[filepath.ToSlash(filepath.Clean(file))] {
				if f.Location.Line >= span.start && f.Location.Line-span.start < span.count {
					return false
				}
			}
			return true
		})
		if r.Status == engine.StatusFail && hadFindings && len(r.Findings) == 0 {
			r.Status = engine.StatusPass
		}
	}
	return results
}

// Use NUL-delimited filenames for arbitrary Git paths. Read each file's hunk headers
// separately so filenames are never reconstructed from Git's quoted patch headers.
func changedLines(ctx context.Context, root, base string) (map[string][]lineSpan, error) {
	git := func(args ...string) ([]byte, error) {
		argv := append([]string{"-C", root, "--literal-pathspecs"}, args...)
		return exec.CommandContext(ctx, "git", argv...).Output()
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
