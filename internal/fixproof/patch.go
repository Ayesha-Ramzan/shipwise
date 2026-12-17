// Package fixproof applies a fix to the user's tree and proves it: build, tests and a re-scan must
// pass, otherwise every touched file is restored byte-for-byte. Nothing here decides *whether* the
// user approved a change; callers ask first.
package fixproof

import (
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// ErrPatch wraps every reason a patch is refused before anything is written.
var ErrPatch = errors.New("patch rejected")

// FileDiff is one file's part of a unified diff. Path is slash-separated and relative to the
// project root. Create and Delete come from a /dev/null side.
type FileDiff struct {
	Path   string
	Create bool
	Delete bool
	Hunks  []Hunk
}

// Hunk is one @@ block. Lines keep their own terminator ("\n", "\r\n", or none for a line marked
// "\ No newline at end of file"), so matching and output are byte-exact.
type Hunk struct {
	OldStart int
	Old      []string // context and removed lines, in order
	New      []string // context and added lines, in order
}

// ParsePatch reads a unified diff (git or plain diff -u). It refuses what it cannot apply exactly:
// binary patches, renames, copies and mode changes. Paths are checked for escapes later, by Apply.
func ParsePatch(data []byte) ([]FileDiff, error) {
	lines := splitLines(string(data))
	var files []FileDiff
	var cur *FileDiff
	seen := map[string]bool{}
	// What the user approves must be exactly what is applied, so lines that would change a file
	// but are not part of a parsed hunk are errors, never skipped.
	afterHunk := false
	// A git block without ---/+++ (an empty file created or deleted) would otherwise vanish.
	inGitBlock, gitBlockHasHeader := false, false
	endGitBlock := func() error {
		if inGitBlock && !gitBlockHasHeader {
			return fmt.Errorf("%w: a file change without content (empty file created or deleted) is not supported", ErrPatch)
		}
		return nil
	}

	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if l == "-- \n" || l == "--\n" {
			break // git format-patch signature: the diff is over
		}
		switch {
		case strings.HasPrefix(l, "diff --git "):
			if err := endGitBlock(); err != nil {
				return nil, err
			}
			inGitBlock, gitBlockHasHeader, afterHunk = true, false, false
			continue
		case afterHunk && len(l) > 0 && (l[0] == '+' || l[0] == '-' || l[0] == ' ') &&
			!(strings.HasPrefix(l, "--- ") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "+++ ")):
			return nil, fmt.Errorf("%w: line outside any hunk (the hunk header counts are wrong?): %q", ErrPatch, strings.TrimRight(l, "\r\n"))
		}
		switch {
		case strings.HasPrefix(l, "GIT binary patch"), strings.HasPrefix(l, "Binary files "):
			return nil, fmt.Errorf("%w: binary patches are not supported", ErrPatch)
		case strings.HasPrefix(l, "rename from "), strings.HasPrefix(l, "copy from "),
			strings.HasPrefix(l, "old mode "), strings.HasPrefix(l, "new mode "):
			return nil, fmt.Errorf("%w: renames, copies and mode changes are not supported: %q", ErrPatch, strings.TrimSpace(l))
		case strings.HasPrefix(l, "--- ") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "+++ "):
			oldP, newP := headerPath(l[4:]), headerPath(lines[i+1][4:])
			fd, err := newFileDiff(oldP, newP)
			if err != nil {
				return nil, err
			}
			if seen[fd.Path] {
				return nil, fmt.Errorf("%w: %s appears twice", ErrPatch, fd.Path)
			}
			seen[fd.Path] = true
			files = append(files, fd)
			cur = &files[len(files)-1]
			gitBlockHasHeader, afterHunk = true, false
			i++
		case strings.HasPrefix(l, "@@"):
			if cur == nil {
				return nil, fmt.Errorf("%w: hunk before any file header", ErrPatch)
			}
			h, next, err := parseHunk(lines, i)
			if err != nil {
				return nil, err
			}
			cur.Hunks = append(cur.Hunks, h)
			afterHunk = true
			i = next - 1
		}
		// Everything else (index, new/deleted file mode, prose) carries nothing we need.
	}
	if err := endGitBlock(); err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%w: no file changes found", ErrPatch)
	}
	for _, f := range files {
		if len(f.Hunks) == 0 {
			return nil, fmt.Errorf("%w: %s has no hunks", ErrPatch, f.Path)
		}
	}
	return files, nil
}

func newFileDiff(oldP, newP string) (FileDiff, error) {
	// git writes a/ and b/ prefixes; strip them only when the header looks like git's, so a real
	// top-level directory named "a" in a plain diff keeps its name.
	gitStyle := (oldP == "/dev/null" || strings.HasPrefix(oldP, "a/")) && (newP == "/dev/null" || strings.HasPrefix(newP, "b/"))
	if gitStyle {
		oldP = strings.TrimPrefix(oldP, "a/")
		newP = strings.TrimPrefix(newP, "b/")
	}
	fd := FileDiff{Create: oldP == "/dev/null", Delete: newP == "/dev/null"}
	switch {
	case fd.Create && fd.Delete:
		return fd, fmt.Errorf("%w: both sides are /dev/null", ErrPatch)
	case fd.Create:
		fd.Path = newP
	case fd.Delete:
		fd.Path = oldP
	default:
		if oldP != newP {
			return fd, fmt.Errorf("%w: renames are not supported (%s → %s)", ErrPatch, oldP, newP)
		}
		fd.Path = newP
	}
	clean := path.Clean(fd.Path)
	if fd.Path == "" || vcsPath(clean) || clean == "." || path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(fd.Path, "\\") {
		return fd, fmt.Errorf("%w: unsafe path %q", ErrPatch, fd.Path)
	}
	fd.Path = clean
	return fd, nil
}

func vcsPath(name string) bool {
	for _, segment := range strings.Split(name, "/") {
		switch strings.ToLower(strings.TrimRight(segment, ". ")) {
		case ".git", ".hg", ".svn":
			return true
		}
	}
	return false
}

// headerPath drops the optional tab + timestamp that diff -u appends, and git's quoting is
// refused rather than guessed.
func headerPath(s string) string {
	s = strings.TrimRight(s, "\r\n")
	if i := strings.IndexByte(s, '\t'); i >= 0 {
		s = s[:i]
	}
	return s
}

func parseHunk(lines []string, i int) (Hunk, int, error) {
	var h Hunk
	head := strings.TrimRight(lines[i], "\r\n")
	var oldN, newN int
	if _, err := fmt.Sscanf(head, "@@ -%s +%s @@", new(string), new(string)); err != nil {
		return h, 0, fmt.Errorf("%w: bad hunk header %q", ErrPatch, head)
	}
	parts := strings.Fields(head)
	var err error
	if h.OldStart, oldN, err = rangeOf(parts[1], '-'); err != nil {
		return h, 0, err
	}
	if _, newN, err = rangeOf(parts[2], '+'); err != nil {
		return h, 0, err
	}
	j := i + 1
	gotOld, gotNew := 0, 0
	for j < len(lines) && (gotOld < oldN || gotNew < newN) {
		l := lines[j]
		if l == "" {
			return h, 0, fmt.Errorf("%w: hunk %q ends early", ErrPatch, head)
		}
		body := l[1:]
		switch l[0] {
		case ' ':
			h.Old, h.New = append(h.Old, body), append(h.New, body)
			gotOld++
			gotNew++
		case '-':
			h.Old = append(h.Old, body)
			gotOld++
		case '+':
			h.New = append(h.New, body)
			gotNew++
		case '\\':
			// handled below for the previous line
		default:
			// Some editors strip the single space of an empty context line.
			if l == "\n" || l == "\r\n" {
				h.Old, h.New = append(h.Old, l), append(h.New, l)
				gotOld++
				gotNew++
			} else {
				return h, 0, fmt.Errorf("%w: unexpected line in hunk %q: %q", ErrPatch, head, strings.TrimRight(l, "\r\n"))
			}
		}
		j++
		// "\ No newline at end of file" applies to the line just read.
		if j < len(lines) && strings.HasPrefix(lines[j], "\\") {
			stripLastEOL(&h, l[0])
			j++
		}
	}
	if gotOld != oldN || gotNew != newN {
		return h, 0, fmt.Errorf("%w: hunk %q has %d/%d lines, header says %d/%d", ErrPatch, head, gotOld, gotNew, oldN, newN)
	}
	if j < len(lines) && strings.HasPrefix(lines[j], "\\") {
		j++
	}
	return h, j, nil
}

func stripLastEOL(h *Hunk, op byte) {
	trim := func(s []string) {
		if n := len(s); n > 0 {
			s[n-1] = strings.TrimSuffix(strings.TrimSuffix(s[n-1], "\n"), "\r")
		}
	}
	switch op {
	case ' ':
		trim(h.Old)
		trim(h.New)
	case '-':
		trim(h.Old)
	case '+':
		trim(h.New)
	}
}

// rangeOf parses "-12,3" / "+12" (count defaults to 1).
func rangeOf(s string, sign byte) (start, count int, err error) {
	if len(s) < 2 || s[0] != sign {
		return 0, 0, fmt.Errorf("%w: bad hunk range %q", ErrPatch, s)
	}
	a, b, found := strings.Cut(s[1:], ",")
	start, err = strconv.Atoi(a)
	count = 1
	if err == nil && found {
		count, err = strconv.Atoi(b)
	}
	if err != nil || start < 0 || count < 0 {
		return 0, 0, fmt.Errorf("%w: bad hunk range %q", ErrPatch, s)
	}
	return start, count, nil
}

// maxOffset bounds how far from its stated line a hunk may be found. Context must still match
// exactly; there is no fuzz.
const maxOffset = 200

// applyHunks returns the new content of one file. Any mismatch is an error: a fix that does not
// apply cleanly must not be guessed into the user's code.
func applyHunks(content string, fd FileDiff) (string, error) {
	src := splitLines(content)
	var out []string
	pos := 0 // first source line not yet copied
	for n, h := range fd.Hunks {
		want := h.OldStart - 1
		if len(h.Old) == 0 { // pure insertion: OldStart is the line *after which* to insert
			want = h.OldStart
		}
		at := -1
		for d := 0; d <= maxOffset && at < 0; d++ {
			for _, c := range []int{want + d, want - d} {
				if c >= pos && c+len(h.Old) <= len(src) && equalAt(src, c, h.Old) {
					at = c
					break
				}
			}
		}
		if at < 0 {
			return "", fmt.Errorf("%w: hunk %d of %s does not match the file (it changed since the patch was made?)", ErrPatch, n+1, fd.Path)
		}
		out = append(out, src[pos:at]...)
		out = append(out, h.New...)
		pos = at + len(h.Old)
	}
	out = append(out, src[pos:]...)
	return strings.Join(out, ""), nil
}

func equalAt(src []string, at int, want []string) bool {
	for i, w := range want {
		if src[at+i] != w {
			return false
		}
	}
	return true
}

// splitLines splits after each "\n", keeping terminators; a last line without one is kept too.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.SplitAfter(s, "\n")
	if parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}
