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
	t.score(r)
	t.line("")
	t.findings(r)
	t.line("")
	t.notChecked(r)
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

func (t *tw) score(r Report) {
	t.line(t.paint(ansiBold, "Score — "+ScoreLabel))
	if r.Score.Overall.Percent == nil {
		t.line("  not available — no check ran, so nothing was checked")
		return
	}
	before := r.Score.Before != nil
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
	row("overall", r.Score.Before, r.Score.Overall)
	for _, c := range r.Score.Categories {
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
			if f.sev == sev {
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
			t.line("  %d. %s", n, orMissing(f.Title, "untitled finding"))
			t.line("     Where:    %s  %s", f.Location, t.paint(ansiDim, "("+f.Tool+" "+f.RuleID+")"))
			t.line("     Risk:     %s", orMissing(f.Risk, "not described by the tool"))
			t.line("     Solution: %s", orMissing(f.Solution, "not described by the tool"))
			if f.Remedy != nil {
				t.line("     Auto-fix: shipwise fix --finding %s%s", shellQuote(f.ID), remedySummary(f.Remedy))
			}
		}
	}
}

func (t *tw) notChecked(r Report) {
	t.line(t.paint(ansiBold, fmt.Sprintf("Not checked (%d)", len(r.NotChecked))))
	switch {
	case r.Score.Overall.Total == 0:
		t.line("  everything — no check ran (no scanner applies or none is installed)")
	case len(r.NotChecked) == 0:
		t.line("  none — every check that applies ran")
	}
	for _, s := range r.NotChecked {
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
