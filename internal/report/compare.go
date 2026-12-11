package report

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Diff is the before → after comparison of two scans of the same project: what changed in the
// score, which findings are fixed, still open or new, and what is left for the user to do by hand.
type Diff struct {
	Project     engine.Project `json:"project"`
	GeneratedAt string         `json:"generated_at"` // of the after scan
	Score       Score          `json:"score"`        // after, with Before set from the earlier scan
	Before      Summary        `json:"before_summary"`
	After       Summary        `json:"after_summary"`

	// Fixed findings are gone from the after scan AND their check ran again, so the absence means
	// something. Their Fix is the one recorded in the before report.
	Fixed []Finding `json:"fixed"`
	// NotConfirmed findings are gone, but their check did not run in the after scan: they may well
	// still be there. They are never counted as fixed.
	NotConfirmed []Finding `json:"not_confirmed"`
	StillOpen    []Finding `json:"still_open"`
	New          []Finding `json:"new"`
	// Manual is what remains for the user: open findings (still open or new) with no automatic fix.
	Manual     []Finding        `json:"manual"`
	NotChecked []engine.Skipped `json:"not_checked"` // in the after scan
}

func Compare(before, after Report) Diff {
	d := Diff{
		Project:      after.Project,
		GeneratedAt:  after.GeneratedAt,
		Before:       before.Summary,
		After:        after.Summary,
		Fixed:        []Finding{},
		NotConfirmed: []Finding{},
		StillOpen:    []Finding{},
		New:          []Finding{},
		Manual:       []Finding{},
		NotChecked:   append([]engine.Skipped{}, after.NotChecked...),
	}
	d.Score = compareScore(before.Score, after.Score)

	beforeIDs := map[string]bool{}
	for _, f := range before.Findings {
		beforeIDs[f.ID] = true
	}
	afterIDs := map[string]bool{}
	for _, f := range after.Findings {
		afterIDs[f.ID] = true
	}

	// Compare builds the Diff. Findings are matched by ID (tool + rule + location), so a fix that moves
	// code to another line shows the old finding as fixed and the same problem as new. That is a
	// limit of line-based IDs, and it errs towards showing more, never towards hiding a problem.
	type key struct{ tool, rule, file, title string }
	group := func(f Finding) key { return key{f.Tool, f.RuleID, f.Location.File, f.Title} }
	moved := map[key][]int{}
	for i, f := range after.Findings {
		if !beforeIDs[f.ID] {
			k := group(f)
			moved[k] = append(moved[k], i)
		}
	}
	matched := make([]bool, len(after.Findings))

	// A tool counts as having run again only if it ended pass or fail in the after scan.
	ran := map[string]bool{}
	for _, c := range after.Checks {
		if c.Status == engine.StatusPass || c.Status == engine.StatusFail {
			ran[c.Tool] = true
		}
	}

	for _, f := range before.Findings {
		k := group(f)
		switch {
		case afterIDs[f.ID]:
			// finding still present in after scan
		case len(moved[k]) != 0:
			i := moved[k][0]
			moved[k] = moved[k][1:]
			matched[i] = true
		case ran[f.Tool]:
			d.Fixed = append(d.Fixed, f)
		default:
			d.NotConfirmed = append(d.NotConfirmed, f)
		}
	}
	for i, f := range after.Findings {
		if beforeIDs[f.ID] || matched[i] {
			d.StillOpen = append(d.StillOpen, f)
		} else {
			d.New = append(d.New, f)
		}
		if f.Fix.Status == FixManual {
			d.Manual = append(d.Manual, f)
		}
	}
	return d
}

// compareScore puts the earlier tallies next to the later ones. An area present in only one scan
// keeps a zero tally (no percent) on the other side, rendered as "—", never as 0 or 100.
func compareScore(before, after Score) Score {
	b := before.Overall
	s := Score{Label: ScoreLabel, Overall: after.Overall, Before: &b, Categories: []CategoryScore{}}
	byCat := map[engine.Category]CategoryScore{}
	for _, c := range after.Categories {
		c.Before = nil
		byCat[c.Category] = c
	}
	for _, c := range before.Categories {
		cs, ok := byCat[c.Category]
		if !ok {
			cs = CategoryScore{Category: c.Category, Tally: tally(engine.Tally{})}
		}
		bt := c.Tally
		cs.Before = &bt
		byCat[c.Category] = cs
	}
	for _, cs := range byCat {
		s.Categories = append(s.Categories, cs)
	}
	slices.SortFunc(s.Categories, func(a, b CategoryScore) int { return strings.Compare(string(a.Category), string(b.Category)) })
	return s
}

// WriteCompareTerminal writes the before → after report for the terminal.
func WriteCompareTerminal(w io.Writer, d Diff, opts Options) error {
	t := &tw{w: w, color: opts.Color}

	t.line(t.paint(ansiBold, "Shipwise before → after report"))
	t.line("Project:  %s", d.Project.Root)
	t.line("Stack:    languages %s; frameworks %s", list(d.Project.Languages), list(d.Project.Frameworks))
	t.line("Date:     %s", dateOf(d.GeneratedAt))
	t.line("")
	t.score(d.Score)

	section := func(title string, fs []Finding, resolved bool, empty string) {
		t.line("")
		t.line(t.paint(ansiBold, fmt.Sprintf("%s (%d)", title, len(fs))))
		if len(fs) == 0 {
			t.line("  %s", empty)
		}
		for i, f := range fs {
			t.finding(i+1, f, true, resolved)
		}
	}
	section("Fixed", d.Fixed, true, "none")
	section("Still open", d.StillOpen, false, "none")
	section("New", d.New, false, "none")
	if len(d.NotConfirmed) > 0 {
		t.line("")
		t.line(t.paint(ansiBold, fmt.Sprintf("Not confirmed (%d)", len(d.NotConfirmed))))
		t.line("  Gone from the report, but the check that found them did not run again, so they are not counted as fixed:")
		for _, f := range d.NotConfirmed {
			t.line("  - %s  %s (%s)", f.Location, orMissing(f.Title, "untitled finding"), f.Tool)
		}
	}

	t.line("")
	t.line(t.paint(ansiBold, fmt.Sprintf("Manual items (%d)", len(d.Manual))))
	if len(d.Manual) == 0 {
		t.line("  none — every open finding has a suggested or applied fix")
	}
	for _, f := range d.Manual {
		t.line("  - [%s] %s  %s", strings.ToUpper(f.Severity), f.Location, orMissing(f.Title, "untitled finding"))
		t.line("      %s", orMissing(f.Solution, "no solution described by the tool"))
	}

	t.line("")
	t.notChecked(d.Score, d.NotChecked)
	t.line("")
	b, a := d.Before, d.After
	t.line("Checks before: %d ran · %d pass · %d fail · %d not checked", b.Ran, b.Pass, b.Fail, b.NotChecked)
	t.line("Checks after:  %d ran · %d pass · %d fail · %d not checked", a.Ran, a.Pass, a.Fail, a.NotChecked)
	return t.err
}

// dateOf keeps the YYYY-MM-DD part of an RFC 3339 timestamp.
func dateOf(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	return ts
}
