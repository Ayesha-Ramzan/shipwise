package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// BeforeLabel and AfterLabel head the two score columns when a before scorecard is given.
const (
	BeforeLabel = "Before"
	AfterLabel  = "After"
)

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiBlue   = "\x1b[34m"
	ansiMag    = "\x1b[35m"
)

var severityColor = map[engine.Severity]string{
	engine.SeverityCritical: ansiMag,
	engine.SeverityHigh:     ansiRed,
	engine.SeverityMedium:   ansiYellow,
	engine.SeverityLow:      ansiBlue,
	engine.SeverityInfo:     ansiDim,
}

// Terminal writes the human report. Sections: header, score, findings by severity, not checked,
// and a one-line checks summary.
func Terminal(w io.Writer, p engine.Project, results []engine.Result, card engine.Scorecard, opts Options) error {
	r := Build(p, results, card, opts)
	t := &tw{w: w, color: opts.Color}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	t.line(t.paint(ansiBold, "Shipwise scan report"))
	t.line("Project:  %s", r.Project.Root)
	t.line("Stack:    languages %s; frameworks %s", list(r.Project.Languages), list(r.Project.Frameworks))
	t.line("Date:     %s", now.Format("2006-01-02"))

	t.line("")
	t.score(r.Score)
	t.line("")
	t.findings(r)
	t.line("")
	t.notChecked(r.Score, r.NotChecked)
	t.line("")
	s := r.Summary
	t.line("Checks: %d ran · %d pass · %d fail · %d not checked", s.Ran, s.Pass, s.Fail, s.NotChecked)
	return t.err
}

// tw writes lines and keeps the first error, so the renderer reads straight through.
type tw struct {
	w     io.Writer
	color bool
	err   error
}

func (t *tw) line(format string, args ...any) {
	if t.err != nil {
		return
	}
	_, t.err = fmt.Fprintf(t.w, format+"\n", args...)
}

func (t *tw) paint(code, s string) string {
	if !t.color {
		return s
	}
	return code + s + ansiReset
}

func (t *tw) score(s Score) {
	t.line(t.paint(ansiBold, "Score — "+ScoreLabel))
	if s.Overall.Percent == nil {
		t.line("  not available — no check ran, so nothing was checked")
		return
	}
	before := s.Before != nil
	if before {
		t.line("  %-12s %-8s   %s", "", BeforeLabel, AfterLabel)
	}
	row := func(name string, b *Tally, a Tally) {
		counts := fmt.Sprintf("%d pass · %d fail · %d not checked", a.Pass, a.Fail, a.NotChecked)
		if a.Total == 0 {
			// Only possible with a before scorecard: the area was checked earlier but not now.
			counts = "not checked in this run"
		}
		if before {
			// Pad before painting: ANSI codes have width 0 on screen but not to %-8s.
			t.line("  %-12s %s → %s  %s", name, pad(scoreText(b), 8), t.paintScore(a, pad(scoreText(&a), 8)), counts)
			return
		}
		t.line("  %-12s %s  %s", name, t.paintScore(a, pad(scoreText(&a), 8)), counts)
	}
	row("overall", s.Before, s.Overall)
	for _, c := range s.Categories {
		row(string(c.Category), c.Before, c.Tally)
	}
	t.line("  %s", t.paint(ansiDim, "A check that did not run counts as not passing."))
}

// scoreText is "N/100", or "—" for an area with no checks in that run.
// It never prints a percent sign: "100%" next to a score reads as a promise Shipwise cannot make.
func scoreText(t *Tally) string {
	if t == nil || t.Percent == nil {
		return "—"
	}
	return fmt.Sprintf("%d/100", *t.Percent)
}

func (t *tw) paintScore(a Tally, s string) string {
	switch {
	case a.Percent == nil:
		return s
	case a.Fail > 0:
		return t.paint(ansiRed, s)
	case a.NotChecked > 0:
		return t.paint(ansiYellow, s)
	}
	return t.paint(ansiGreen, s)
}

func (t *tw) findings(r Report) {
	t.line(t.paint(ansiBold, fmt.Sprintf("Findings (%d)", len(r.Findings))))
	if len(r.Findings) == 0 {
		if r.Summary.Ran == 0 {
			t.line("  none reported — but no check ran, so this means nothing")
		} else {
			t.line("  none reported by the checks that ran")
		}
		return
	}
	n := 0
	for sev := engine.SeverityCritical; sev >= engine.SeverityInfo; sev-- {
		var group []Finding
		for _, f := range r.Findings {
			if f.rank() == sev {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		t.line("")
		t.line("  %s", t.paint(severityColor[sev]+ansiBold, fmt.Sprintf("%s (%d)", strings.ToUpper(sev.String()), len(group))))
		for _, f := range group {
			n++
			t.finding(n, f, false, false)
		}
	}
}

// finding prints one finding: problem, where, risk, solution, fix status, auto-fix command and the
// code diff when there is one. tag adds the severity to the title line (lists that mix severities);
// resolved words the fix status for a finding that is gone from the later scan.
func (t *tw) finding(n int, f Finding, tag, resolved bool) {
	title := orMissing(f.Title, "untitled finding")
	if tag {
		title = t.paint(severityColor[f.rank()]+ansiBold, "["+strings.ToUpper(f.Severity)+"]") + " " + title
	}
	t.line("  %d. %s", n, title)
	t.line("     Where:    %s  %s", f.Location, t.paint(ansiDim, "("+f.Tool+" "+f.RuleID+")"))
	t.line("     Risk:     %s", orMissing(f.Risk, "not described by the tool"))
	t.line("     Solution: %s", orMissing(f.Solution, "not described by the tool"))
	fix := fixLabel(f.Fix.Status, resolved)
	if f.Fix.Note != "" {
		fix += " — " + f.Fix.Note
	}
	t.line("     Fix:      %s", fix)
	if offerAutoFix(f, resolved) {
		t.line("     Auto-fix: shipwise fix --finding %s%s", shellQuote(f.ID), remedySummary(f.Remedy))
	}
	if f.Fix.Diff == "" {
		return
	}
	t.line("     Diff:")
	for _, l := range diffLines(f.Fix.Diff) {
		text := "       " + l.Text
		switch l.Class {
		case "add":
			text = t.paint(ansiGreen, text)
		case "del":
			text = t.paint(ansiRed, text)
		case "hunk":
			text = t.paint(ansiDim, text)
		}
		t.line("%s", text)
	}
}

// offerAutoFix: the command is only useful while there is something left to fix. After the fix was
// applied (or the finding is gone) printing it would invite running a fix twice.
func offerAutoFix(f Finding, resolved bool) bool {
	return f.Remedy != nil && !resolved && f.Fix.Status != FixApplied
}

// fixLabel words a fix status. resolved is true for a finding that is gone from the later scan, so
// "manual" reads "resolved by a manual change" instead of "needs your change".
func fixLabel(s FixStatus, resolved bool) string {
	switch {
	case s == FixApplied:
		return "applied — build, tests and re-scan passed"
	case s == FixSuggested && resolved:
		return "resolved after a suggested fix"
	case s == FixSuggested:
		return "suggested — not applied"
	case resolved:
		return "resolved by a manual change"
	}
	return "manual — needs your change"
}

// diffLine is one line of a unified diff with the class a renderer colors it by.
type diffLine struct{ Class, Text string }

// diffLines splits a unified diff for display. It only classifies lines; it never alters text.
func diffLines(diff string) []diffLine {
	var out []diffLine
	for _, l := range strings.Split(strings.TrimRight(diff, "\n"), "\n") {
		c := "ctx"
		switch {
		case strings.HasPrefix(l, "+++"), strings.HasPrefix(l, "---"):
			c = "file"
		case strings.HasPrefix(l, "@@"):
			c = "hunk"
		case strings.HasPrefix(l, "+"):
			c = "add"
		case strings.HasPrefix(l, "-"):
			c = "del"
		}
		out = append(out, diffLine{Class: c, Text: l})
	}
	return out
}

func (t *tw) notChecked(s Score, skipped []engine.Skipped) {
	t.line(t.paint(ansiBold, fmt.Sprintf("Not checked (%d)", len(skipped))))
	switch {
	case s.Overall.Total == 0:
		t.line("  everything — no check ran (no scanner applies or none is installed)")
	case len(skipped) == 0:
		t.line("  none — every check that applies ran")
	}
	for _, s := range skipped {
		t.line("  - %s: %s", s.Tool, s.Reason)
	}
}

// shellQuote makes the id safe to paste into a POSIX shell: real ids contain "|" (a pipe) and
// "@", so an unquoted id would run a different command.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// remedySummary is the short "(upgrade pkg from → to)" note after the command; empty for a kind
// the report does not know, so it never guesses what an unknown remedy does.
func remedySummary(r *engine.Remedy) string {
	if r.Kind != engine.RemedyUpgrade {
		return ""
	}
	return fmt.Sprintf("  (upgrade %s %s → %s)", r.Package, r.From, r.To)
}

func pad(s string, n int) string {
	if w := len([]rune(s)); w < n {
		return s + strings.Repeat(" ", n-w)
	}
	return s
}

func orMissing(s, missing string) string {
	if strings.TrimSpace(s) == "" {
		return missing
	}
	return s
}

func list(xs []string) string {
	if len(xs) == 0 {
		return "none detected"
	}
	return strings.Join(xs, ", ")
}
