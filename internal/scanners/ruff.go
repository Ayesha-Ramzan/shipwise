package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Ruff lints Python for bugs, plus its bandit (S) security and bugbear (B) rule sets.
type Ruff struct {
	ensure ensureFunc
	run    runFunc
}

// NewRuff returns the Ruff scanner backed by the pinned, verified binary.
func NewRuff() *Ruff { return &Ruff{ensure: defaultEnsure, run: runArgv} }

func (r *Ruff) Name() string { return "ruff" }

func (r *Ruff) Applies(p engine.Project) bool { return hasLanguage(p, "python") }

func (r *Ruff) Scan(ctx context.Context, p engine.Project) engine.Result {
	const tool = "ruff"
	root, err := absRoot(p.Root)
	if err != nil {
		return notChecked(tool, "cannot resolve project root: %v", err)
	}
	bin, err := r.ensure(ctx, tool)
	if err != nil {
		return notChecked(tool, "ruff not available: %v", err)
	}
	// The project's own ruff config still applies; S and B are added on top, not replacing it.
	// --no-cache keeps ruff from writing .ruff_cache into the user's tree (no unapproved writes),
	// and there is deliberately no --fix. --exit-zero makes any non-zero exit mean "ruff failed".
	args := []string{
		"check",
		"--output-format", "json",
		"--no-cache",
		"--exit-zero",
		"--extend-select", "S,B",
		root,
	}
	stdout, stderr, code, err := r.run(ctx, command{bin: bin, args: args, dir: root})
	if err != nil {
		return notChecked(tool, "ruff did not finish: %v", err)
	}
	if code != 0 {
		return notChecked(tool, "ruff exited with code %d: %s", code, stderrTail(stderr))
	}
	findings, err := parseRuff(stdout, root)
	if err != nil {
		return notChecked(tool, "%v", err)
	}
	return done(tool, findings, engine.CategoryBug)
}

type ruffDiagnostic struct {
	Code     *string `json:"code"` // null for some parser diagnostics in older versions
	Name     string  `json:"name"`
	Message  string  `json:"message"`
	Filename string  `json:"filename"`
	URL      *string `json:"url"`
	Location struct {
		Row    int `json:"row"`
		Column int `json:"column"`
	} `json:"location"`
}

func parseRuff(data []byte, root string) ([]engine.Finding, error) {
	var diags []ruffDiagnostic
	if err := json.Unmarshal(data, &diags); err != nil {
		return nil, fmt.Errorf("unreadable ruff report: %v", err)
	}
	if diags == nil && strings.TrimSpace(string(data)) != "[]" {
		return nil, fmt.Errorf("unreadable ruff report: not a JSON array")
	}
	findings := make([]engine.Finding, 0, len(diags))
	for _, d := range diags {
		code := d.Name
		if d.Code != nil && *d.Code != "" {
			code = *d.Code
		}
		if code == "" {
			code = "unknown"
		}
		file := relPath(root, d.Filename)
		sev, cat := ruffClass(code)
		solution := "Fix the code as the rule describes."
		if d.URL != nil && *d.URL != "" {
			solution = "Fix the code as the rule describes: " + *d.URL
		}
		if code == "invalid-syntax" {
			solution = "Fix the syntax error; the file cannot run and no other check can analyse it."
		}
		findings = append(findings, engine.Finding{
			ID:       fmt.Sprintf("ruff|%s|%s:%d:%d", code, file, d.Location.Row, d.Location.Column),
			Tool:     "ruff",
			RuleID:   code,
			Title:    d.Message, // the rule code travels in RuleID; reports print it next to the title
			Risk:     ruffRisk(cat, code),
			Solution: solution,
			Severity: sev,
			Category: cat,
			Location: engine.Location{File: file, Line: d.Location.Row, Column: d.Location.Column},
		})
	}
	return findings, nil
}

// ruffClass maps a rule code to severity and area. Ruff labels every diagnostic "error", so its
// own severity field carries no information; the rule family does.
func ruffClass(code string) (engine.Severity, engine.Category) {
	switch {
	case code == "invalid-syntax" || code == "E999":
		return engine.SeverityHigh, engine.CategoryBug
	case strings.HasPrefix(code, "S"): // flake8-bandit
		return engine.SeverityMedium, engine.CategorySecurity
	case strings.HasPrefix(code, "F82"), strings.HasPrefix(code, "F63"), strings.HasPrefix(code, "F7"):
		// undefined names, broken comparisons/asserts, misplaced statements: real runtime bugs
		return engine.SeverityMedium, engine.CategoryBug
	default:
		return engine.SeverityLow, engine.CategoryBug
	}
}

func ruffRisk(cat engine.Category, code string) string {
	switch {
	case code == "invalid-syntax" || code == "E999":
		return "The file does not parse, so importing or running it fails."
	case cat == engine.CategorySecurity:
		return "A pattern that commonly leads to a security vulnerability (bandit rule)."
	default:
		return "Likely bug or dead code that can hide a real mistake."
	}
}
