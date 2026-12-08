package initcmd

import (
	"fmt"
	"strings"
)

// diffContext is the number of unchanged lines shown around each change.
const diffContext = 3

// maxDiffLines bounds the LCS table (lines × lines). Agent config files are small; beyond this the
// diff falls back to a summary instead of using a lot of memory.
const maxDiffLines = 3000

// unifiedDiff renders a unified diff of old → new for the user to approve. old is nil for a new file.
func unifiedDiff(name string, old, new []byte) string {
	var b strings.Builder
	a, z := splitLines(old), splitLines(new)
	if old == nil {
		fmt.Fprintf(&b, "--- /dev/null\n+++ %s (new file)\n", name)
	} else {
		fmt.Fprintf(&b, "--- %s\n+++ %s\n", name, name)
	}
	if len(a) > maxDiffLines || len(z) > maxDiffLines {
		fmt.Fprintf(&b, "(too large to show: %d lines → %d lines)\n", len(a), len(z))
		return b.String()
	}
	ops := diffOps(a, z)
	// Each changed line claims diffContext lines around it; overlapping claims merge into one hunk.
	var hunks [][2]int
	for k, o := range ops {
		if o.kind == ' ' {
			continue
		}
		s, e := max(0, k-diffContext), min(len(ops), k+diffContext+1)
		if n := len(hunks); n > 0 && s <= hunks[n-1][1] {
			hunks[n-1][1] = max(hunks[n-1][1], e)
		} else {
			hunks = append(hunks, [2]int{s, e})
		}
	}
	for _, hk := range hunks {
		start, end := hk[0], hk[1]
		h := ops[start:end]
		aStart, aLen, zStart, zLen := h[0].a+1, 0, h[0].z+1, 0
		for _, o := range h {
			if o.kind != '+' {
				aLen++
			}
			if o.kind != '-' {
				zLen++
			}
		}
		if aLen == 0 {
			aStart--
		}
		if zLen == 0 {
			zStart--
		}
		fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", aStart, aLen, zStart, zLen)
		for _, o := range h {
			b.WriteByte(o.kind)
			b.WriteString(o.text)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

type op struct {
	kind byte // ' ', '-', '+'
	text string
	a, z int // index of this line (or the next one) in old and new
}

// diffOps is a longest-common-subsequence line diff.
func diffOps(a, z []string) []op {
	n, m := len(a), len(z)
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == z[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var ops []op
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && a[i] == z[j]:
			ops = append(ops, op{' ', a[i], i, j})
			i, j = i+1, j+1
		case i < n && (j == m || lcs[i+1][j] >= lcs[i][j+1]): // deletions first, as in diff -u
			ops = append(ops, op{'-', a[i], i, j})
			i++
		default:
			ops = append(ops, op{'+', z[j], i, j})
			j++
		}
	}
	return ops
}

func splitLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}
