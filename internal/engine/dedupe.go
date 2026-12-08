package engine

import (
	"cmp"
	"slices"
)

// Dedupe merges findings that share a Key (the same problem reported by several tools), keeping the
// most severe copy — on a tie, the first one seen — and returns them ranked: severity (worst first),
// then file, line, column and rule, so output order is stable across runs.
func Dedupe(findings []Finding) []Finding {
	byKey := make(map[string]int, len(findings))
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		k := f.Key()
		if i, ok := byKey[k]; ok {
			if f.Severity > out[i].Severity {
				out[i] = f
			}
			continue
		}
		byKey[k] = len(out)
		out = append(out, f)
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(b.Severity, a.Severity),
			cmp.Compare(a.Location.File, b.Location.File),
			cmp.Compare(a.Location.Line, b.Location.Line),
			cmp.Compare(a.Location.Column, b.Location.Column),
			cmp.Compare(a.RuleID, b.RuleID),
		)
	})
	return out
}
