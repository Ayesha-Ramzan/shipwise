// Package report turns a scan's results into what the user reads: a terminal report and a stable
// JSON document. Both are rendered from one view model (Report), so the two formats can never
// disagree about the facts.
package report

import (
	"slices"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// SchemaVersion is bumped on any breaking change to the JSON document. Adding a field is not
// breaking; renaming, removing or changing the type of one is.
const SchemaVersion = 1

// ScoreLabel names what the score measures. Never call it a security level: a score only says how
// many of the checks Shipwise knows about passed.
const ScoreLabel = "known checks passing"

// Options control rendering. The zero value is valid: plain text, today's date, no before column.
type Options struct {
	// Color enables ANSI colors. The caller decides (TTY and NO_COLOR); the report never probes.
	Color bool
	// Now is the report date; zero means time.Now(). Tests pin it for golden files.
	Now time.Time
	// Before is the scorecard of an earlier run. When set, scores show before → after columns.
	Before *engine.Scorecard
	// Fixes holds what `shipwise fix` did or proposes, by finding ID. The report never decides a
	// fix status itself, so it does not import fixproof; the caller passes the facts in.
	Fixes map[string]Fix
	// ToolVersion is recorded in SARIF (tool.driver.version); empty omits it.
	ToolVersion  string
	GuardServers []GuardServer
}

// FixStatus says what happened to a finding's fix. Only FixApplied claims a proven change.
type FixStatus string

const (
	// FixApplied: the change is in the tree and build, tests and re-scan passed (fix proof).
	FixApplied FixStatus = "applied_tested"
	// FixSuggested: a fix is known but nothing was written.
	FixSuggested FixStatus = "suggested"
	// FixManual: no automatic fix; the user has to change the code.
	FixManual FixStatus = "manual"
)

// Fix is the fix status of one finding, with the code diff when there is one.
type Fix struct {
	Status FixStatus `json:"status"`
	Diff   string    `json:"diff,omitempty"` // unified diff, as shown to the user
	Note   string    `json:"note,omitempty"`
}

// Report is the view model shared by every format, and also the JSON document itself.
type Report struct {
	SchemaVersion int              `json:"schema_version"`
	Tool          string           `json:"tool"`
	GeneratedAt   string           `json:"generated_at"`
	Project       engine.Project   `json:"project"`
	Score         Score            `json:"score"`
	Summary       Summary          `json:"summary"`
	Checks        []Check          `json:"checks"`
	Findings      []Finding        `json:"findings"`
	NotChecked    []engine.Skipped `json:"not_checked"`
	GuardServers  []GuardServer    `json:"guard_servers,omitempty"`
}

// Score is the overall and per-area share of known checks passing.
type Score struct {
	Label      string          `json:"label"`
	Overall    Tally           `json:"overall"`
	Before     *Tally          `json:"before,omitempty"`
	Categories []CategoryScore `json:"categories"`
}

// CategoryScore is one area's tally, with the earlier run's tally when a before scorecard was given.
type CategoryScore struct {
	Category engine.Category `json:"category"`
	Tally
	Before *Tally `json:"before,omitempty"`
}

// Tally mirrors engine.Tally with the derived numbers spelled out. Percent is null when no check
// ran: there is no score then, and a reader must not see 0 or 100.
type Tally struct {
	Pass       int  `json:"pass"`
	Fail       int  `json:"fail"`
	NotChecked int  `json:"not_checked"`
	Total      int  `json:"total"`
	Percent    *int `json:"percent"`
}

// Summary is the one-line count of checks. Ran counts checks that completed (pass or fail).
type Summary struct {
	Ran        int `json:"ran"`
	Pass       int `json:"pass"`
	Fail       int `json:"fail"`
	NotChecked int `json:"not_checked"`
	Findings   int `json:"findings"`
}

// Check is one scanner run and its honest outcome.
type Check struct {
	Tool     string             `json:"tool"`
	Status   engine.CheckStatus `json:"status"`
	Reason   string             `json:"reason,omitempty"`
	Findings int                `json:"findings"`
}

// Finding is engine.Finding with the severity as a word, so JSON readers need no lookup table.
type Finding struct {
	ID       string          `json:"id"`
	Tool     string          `json:"tool"`
	RuleID   string          `json:"rule_id"`
	Title    string          `json:"title"`
	Risk     string          `json:"risk"`
	Solution string          `json:"solution"`
	Severity string          `json:"severity"`
	Category engine.Category `json:"category"`
	Location engine.Location `json:"location"`
	CWE      []string        `json:"cwe,omitempty"`
	OWASP    []string        `json:"owasp,omitempty"`
	// Remedy is set when `shipwise fix --finding <id>` can try the fix automatically. Absent, not
	// null, otherwise, so agents can test for the key.
	Remedy *engine.Remedy `json:"remedy,omitempty"`
	// Fix is always present: every finding shows its fix status, even when it is just "manual".
	Fix Fix `json:"fix"`
}

// rank turns the severity word back into an engine.Severity. It is derived, not stored, so a
// Report read back from JSON still groups correctly.
func (f Finding) rank() engine.Severity { return engine.ParseSeverity(f.Severity) }

// fixFor decides the fix of one finding. A missing or unknown status never claims more than the
// evidence supports: a finding with a Remedy is "suggested", anything else "manual".
func fixFor(f engine.Finding, fixes map[string]Fix) Fix {
	fx := fixes[f.ID]
	switch fx.Status {
	case FixApplied, FixSuggested, FixManual:
	default:
		fx.Status = FixManual
		if f.Remedy != nil {
			fx.Status = FixSuggested
		}
	}
	return fx
}

// Build assembles the view model. Findings from all results are deduped and ranked by the engine.
func Build(p engine.Project, results []engine.Result, card engine.Scorecard, opts Options) Report {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	r := Report{
		GuardServers:  opts.GuardServers,
		SchemaVersion: SchemaVersion,
		Tool:          "shipwise",
		GeneratedAt:   now.UTC().Format(time.RFC3339),
		Project:       p,
		Score:         Score{Label: ScoreLabel, Overall: tally(card.Overall), Categories: []CategoryScore{}},
		Checks:        []Check{},
		Findings:      []Finding{},
		NotChecked:    append([]engine.Skipped{}, card.NotChecked...),
	}
	if r.Project.Languages == nil {
		r.Project.Languages = []string{}
	}
	if r.Project.Frameworks == nil {
		r.Project.Frameworks = []string{}
	}

	cats := make([]engine.Category, 0, len(card.Categories))
	for c := range card.Categories {
		cats = append(cats, c)
	}
	if opts.Before != nil {
		b := tally(opts.Before.Overall)
		r.Score.Before = &b
		for c := range opts.Before.Categories {
			cats = append(cats, c)
		}
	}
	slices.Sort(cats)
	for _, c := range slices.Compact(cats) {
		cs := CategoryScore{Category: c, Tally: tally(card.Categories[c])}
		if opts.Before != nil {
			if bt, ok := opts.Before.Categories[c]; ok {
				b := tally(bt)
				cs.Before = &b
			}
		}
		r.Score.Categories = append(r.Score.Categories, cs)
	}

	var all []engine.Finding
	for _, res := range results {
		r.Checks = append(r.Checks, Check{Tool: res.Tool, Status: res.Status, Reason: res.Reason, Findings: len(res.Findings)})
		all = append(all, res.Findings...)
	}
	for _, f := range engine.Dedupe(all) {
		r.Findings = append(r.Findings, Finding{
			ID: f.ID, Tool: f.Tool, RuleID: f.RuleID, Title: f.Title, Risk: f.Risk, Solution: f.Solution,
			Severity: f.Severity.String(), Category: f.Category, Location: f.Location, CWE: f.CWE, OWASP: f.OWASP,
			Remedy: f.Remedy, Fix: fixFor(f, opts.Fixes),
		})
	}

	o := card.Overall
	r.Summary = Summary{Ran: o.Pass + o.Fail, Pass: o.Pass, Fail: o.Fail, NotChecked: o.NotChecked, Findings: len(r.Findings)}
	return r
}

func tally(t engine.Tally) Tally {
	out := Tally{Pass: t.Pass, Fail: t.Fail, NotChecked: t.NotChecked, Total: t.Total()}
	if pct, ok := t.Percent(); ok {
		out.Percent = &pct
	}
	return out
}
