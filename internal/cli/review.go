package cli

import (
	"context"
	"fmt"
	"io"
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
	dir, err := os.MkdirTemp("", "shipwise-review-")
	if err != nil {
		return []engine.Result{reviewCoverage("cannot create review snapshot: " + err.Error())}
	}
	defer os.RemoveAll(dir)
	root, err := os.OpenRoot(p.Root)
	if err != nil {
		return []engine.Result{reviewCoverage("cannot open worktree: " + err.Error())}
	}
	defer root.Close()
	var results []engine.Result
	for _, file := range slices.Sorted(mapKeys(changed)) {
		if err := prepareCtx.Err(); err != nil {
			return append(results, reviewCoverage("review snapshot interrupted: "+err.Error()))
		}
		if err := snapshotReviewFile(root, dir, file); err != nil {
			results = append(results, reviewCoverage(fmt.Sprintf("cannot include %q: %v", file, err)))
			delete(changed, file)
		}
	}
	if len(changed) == 0 {
		return results
	}
	snapshot := p
	snapshot.Root = dir
	reviewScanners := make([]engine.Scanner, 0, len(scanners))
	for _, scanner := range scanners {
		s := reviewScanner{Scanner: scanner, project: p, lines: changed}
		if limited, ok := scanner.(interface{ ReviewLimitation() string }); ok {
			s.limitation = limited.ReviewLimitation()
		}
		reviewScanners = append(reviewScanners, s)
	}
	results = append(results, engine.RunWithTimeout(ctx, snapshot, reviewScanners, timeout)...)
	return results
}

func reviewCoverage(reason string) engine.Result {
	return engine.Result{Tool: "review snapshot", Status: engine.StatusNotChecked, Reason: reason}
}

func mapKeys(m map[string][]lineSpan) func(func(string) bool) {
	return func(yield func(string) bool) {
		for key := range m {
			if !yield(key) {
				return
			}
		}
	}
}

func snapshotReviewFile(root *os.Root, snapshot, name string) error {
	relative, err := filepath.Localize(name)
	if err != nil {
		return err
	}
	info, err := root.Lstat(relative)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("only regular files can be copied")
	}
	src, err := root.Open(relative)
	if err != nil {
		return err
	}
	defer src.Close()
	opened, err := src.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return fmt.Errorf("file changed while preparing review")
	}
	file := filepath.Join(snapshot, relative)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	dst, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, src)
	closeErr := dst.Close()
	if copyErr != nil || closeErr != nil {
		// Abort the snapshot if partial content cannot be removed.
		return removePartialSnapshotFile(file, copyErr, closeErr)
	}
	return nil
}

// removePartialSnapshotFile removes a partially written snapshot file and returns
// a combined error describing why the write failed.
func removePartialSnapshotFile(file string, copyErr, closeErr error) error {
	_ = os.Remove(file)
	var parts []string
	if copyErr != nil {
		parts = append(parts, copyErr.Error())
	}
	if closeErr != nil {
		parts = append(parts, closeErr.Error())
	}
	return fmt.Errorf("snapshot write failed: %s", strings.Join(parts, "; "))
}

type reviewScanner struct {
	engine.Scanner
	project    engine.Project
	lines      map[string][]lineSpan
	limitation string
}

func (s reviewScanner) Applies(snapshot engine.Project) bool {
	if s.limitation != "" {
		return s.Scanner.Applies(s.project)
	}
	return s.Scanner.Applies(snapshot)
}

func (s reviewScanner) Scan(ctx context.Context, snapshot engine.Project) engine.Result {
	if s.limitation != "" {
		return engine.Result{Tool: s.Name(), Status: engine.StatusNotChecked, Reason: s.limitation}
	}
	r := s.Scanner.Scan(ctx, snapshot)
	original := r.Findings
	r.Findings = make([]engine.Finding, 0, len(original))
	for _, f := range original {
		file := f.Location.File
		if filepath.IsAbs(file) {
			relative, err := filepath.Rel(snapshot.Root, file)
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
