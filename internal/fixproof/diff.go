package fixproof

import (
	"bytes"
	"fmt"
	"strings"
)

// diffContext is the number of unchanged lines around each change, as in `diff -u`.
const diffContext = 3

// maxEditDistance bounds the Myers search (time and memory grow with it). Beyond it the file is
// shown as fully replaced: still a correct diff, just not a minimal one.
const maxEditDistance = 2000

// UnifiedDiff returns a git-style unified diff that turns a into b for one file, or nil when they
// are equal. path is slash-separated and relative to the project root. The output is exactly what
// ParsePatch/Apply accept, so a generated diff goes through the same checks as a user's patch.
func UnifiedDiff(path string, a, b []byte) []byte {
	if string(a) == string(b) {
		return nil
	}
	x, y := splitLines(string(a)), splitLines(string(b))
	ops := diffLines(x, y)

	var out strings.Builder
	oldName, newName := "a/"+path, "b/"+path
	if len(a) == 0 {
		oldName = "/dev/null"
	}
	if len(b) == 0 {
		newName = "/dev/null"
	}
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", oldName, newName)

	// Group ops into hunks: a run of changes plus up to diffContext equal lines on each side.
	i := 0
	for i < len(ops) {
		if ops[i].kind == opEqual {
			i++
			continue
		}
		start := max(i-diffContext, 0)
		for start < i && ops[start].kind != opEqual {
			start++
		}
		end := i
		for end < len(ops) {
			if ops[end].kind != opEqual {
				end++
				continue
			}
			run := end
			for run < len(ops) && ops[run].kind == opEqual {
				run++
			}
			if run == len(ops) || run-end > 2*diffContext {
				end = min(end+diffContext, run)
				break
			}
			end = run
		}
		writeHunk(&out, ops[start:end])
		i = end
	}
	return []byte(out.String())
}

type opKind byte

const (
	opEqual  opKind = ' '
	opDelete opKind = '-'
	opInsert opKind = '+'
)

type diffOp struct {
	kind opKind
	line string
	oldN int // 1-based line number in a (equal/delete), or the line before (insert)
	newN int // 1-based line number in b (equal/insert), or the line before (delete)
}

func writeHunk(out *strings.Builder, ops []diffOp) {
	oldStart, newStart, oldLen, newLen := 0, 0, 0, 0
	for i, o := range ops {
		if i == 0 {
			oldStart, newStart = o.oldN, o.newN
			if o.kind == opInsert {
				oldStart++ // oldN is the line before the insertion
			}
			if o.kind == opDelete {
				newStart++
			}
		}
		if o.kind != opInsert {
			oldLen++
		}
		if o.kind != opDelete {
			newLen++
		}
	}
	// Unified format: a range with length 0 names the line *before* it.
	if oldLen == 0 {
		oldStart--
	}
	if newLen == 0 {
		newStart--
	}
	fmt.Fprintf(out, "@@ -%s +%s @@\n", hunkRange(oldStart, oldLen), hunkRange(newStart, newLen))
	for _, o := range ops {
		out.WriteByte(byte(o.kind))
		out.WriteString(o.line)
		if !strings.HasSuffix(o.line, "\n") {
			out.WriteString("\n\\ No newline at end of file\n")
		}
	}
}

func hunkRange(start, n int) string {
	if n == 1 {
		return fmt.Sprint(start)
	}
	return fmt.Sprintf("%d,%d", start, n)
}

// diffLines is Myers' O((N+M)·D) shortest edit script, with common prefix/suffix trimmed first
// (an upgrade touches a few lines of a large lockfile).
func diffLines(x, y []string) []diffOp {
	pre := 0
	for pre < len(x) && pre < len(y) && x[pre] == y[pre] {
		pre++
	}
	suf := 0
	for suf < len(x)-pre && suf < len(y)-pre && x[len(x)-1-suf] == y[len(y)-1-suf] {
		suf++
	}
	mx, my := x[pre:len(x)-suf], y[pre:len(y)-suf]

	var ops []diffOp
	ai, bi := 0, 0 // lines of x and y emitted so far
	emit := func(k opKind, line string) {
		switch k {
		case opEqual:
			ai++
			bi++
			ops = append(ops, diffOp{k, line, ai, bi})
		case opDelete:
			ai++
			ops = append(ops, diffOp{k, line, ai, bi})
		case opInsert:
			bi++
			ops = append(ops, diffOp{k, line, ai, bi})
		}
	}
	for _, l := range x[:pre] {
		emit(opEqual, l)
	}
	for _, e := range myers(mx, my) {
		emit(e.kind, e.line)
	}
	for _, l := range x[len(x)-suf:] {
		emit(opEqual, l)
	}
	return ops
}

type edit struct {
	kind opKind
	line string
}

func myers(a, b []string) []edit {
	n, m := len(a), len(b)
	if n == 0 || m == 0 {
		return replaceAll(a, b)
	}
	maxD := min(n+m, maxEditDistance)
	off := maxD + 1
	v := make([]int, 2*maxD+3)
	// trace[d] holds V before step d, only for diagonals -d-1..d+1 (all step d reads), so memory
	// is O(D²) instead of O(D·(N+M)).
	var trace [][]int
	found := -1
	for d := 0; d <= maxD && found < 0; d++ {
		trace = append(trace, append([]int(nil), v[off-d-1:off+d+2]...))
		for k := -d; k <= d; k += 2 {
			var xi int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				xi = v[off+k+1] // down: insertion
			} else {
				xi = v[off+k-1] + 1 // right: deletion
			}
			yi := xi - k
			for xi < n && yi < m && a[xi] == b[yi] {
				xi++
				yi++
			}
			v[off+k] = xi
			if xi >= n && yi >= m {
				found = d
				break
			}
		}
	}
	if found < 0 {
		return replaceAll(a, b)
	}
	// Backtrack through the saved V arrays from (n, m) to (0, 0).
	var rev []edit
	xi, yi := n, m
	for d := found; d > 0; d-- {
		vd := func(k int) int { return trace[d][k+d+1] }
		k := xi - yi
		var prevK int
		if k == -d || (k != d && vd(k-1) < vd(k+1)) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		px := vd(prevK)
		py := px - prevK
		for xi > px && yi > py {
			xi--
			yi--
			rev = append(rev, edit{opEqual, a[xi]})
		}
		if xi == px {
			yi--
			rev = append(rev, edit{opInsert, b[yi]})
		} else {
			xi--
			rev = append(rev, edit{opDelete, a[xi]})
		}
	}
	for xi > 0 && yi > 0 {
		xi--
		yi--
		rev = append(rev, edit{opEqual, a[xi]})
	}
	out := make([]edit, len(rev))
	for i, e := range rev {
		out[len(rev)-1-i] = e
	}
	return out
}

func replaceAll(a, b []string) []edit {
	out := make([]edit, 0, len(a)+len(b))
	for _, l := range a {
		out = append(out, edit{opDelete, l})
	}
	for _, l := range b {
		out = append(out, edit{opInsert, l})
	}
	return out
}

// lineShift describes a changed run without storing one entry per line in a file.
type lineShift struct {
	start              int // first old line affected
	oldCount, newCount int
}

func mapEditedLines(before, after []byte) []lineShift {
	if bytes.Equal(before, after) {
		return nil
	}
	var shifts []lineShift
	var current *lineShift
	old := 1
	for _, op := range diffLines(splitLines(string(before)), splitLines(string(after))) {
		if op.kind == opEqual {
			current = nil
			old++
			continue
		}
		if current == nil {
			shifts = append(shifts, lineShift{start: old})
			current = &shifts[len(shifts)-1]
		}
		if op.kind == opDelete {
			current.oldCount++
			old++
		} else {
			current.newCount++
		}
	}
	return shifts
}

func remapLine(shifts []lineShift, line int) int {
	delta := 0
	for _, change := range shifts {
		if line < change.start {
			break
		}
		if line < change.start+change.oldCount {
			return -1 // a modified or removed line cannot identify the same finding
		}
		delta += change.newCount - change.oldCount
	}
	return line + delta
}
