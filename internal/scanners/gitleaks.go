package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Gitleaks finds hard-coded secrets in the files of the project (not its git history).
type Gitleaks struct {
	ensure ensureFunc
	run    runFunc
}

// NewGitleaks returns the Gitleaks scanner backed by the pinned, verified binary.
func NewGitleaks() *Gitleaks { return &Gitleaks{ensure: defaultEnsure, run: runArgv} }

func (g *Gitleaks) Name() string { return "gitleaks" }

// Applies is always true: a secret can sit in any file of any stack.
func (g *Gitleaks) Applies(engine.Project) bool { return true }

func (g *Gitleaks) Scan(ctx context.Context, p engine.Project) engine.Result {
	const tool = "gitleaks"
	root, err := absRoot(p.Root)
	if err != nil {
		return notChecked(tool, "cannot resolve project root: %v", err)
	}
	bin, err := g.ensure(ctx, tool)
	if err != nil {
		return notChecked(tool, "gitleaks not available: %v", err)
	}
	tmp, err := os.MkdirTemp("", "shipwise-gitleaks-*")
	if err != nil {
		return notChecked(tool, "cannot create report dir: %v", err)
	}
	defer os.RemoveAll(tmp)
	report := filepath.Join(tmp, "report.json")

	// --redact keeps secret values out of the report and logs, so they never reach a Finding,
	// a terminal or an LLM prompt. --exit-code 0 makes any non-zero exit mean "gitleaks failed".
	args := []string{
		"dir", root,
		"--report-format", "json",
		"--report-path", report,
		"--redact",
		"--no-banner",
		"--log-level", "error",
		"--exit-code", "0",
	}
	_, stderr, code, err := g.run(ctx, command{bin: bin, args: args})
	if err != nil {
		return notChecked(tool, "gitleaks did not finish: %v", err)
	}
	if code != 0 {
		return notChecked(tool, "gitleaks exited with code %d: %s", code, stderrTail(stderr))
	}
	data, err := os.ReadFile(report)
	if err != nil {
		return notChecked(tool, "gitleaks wrote no report: %v", err)
	}
	findings, err := parseGitleaks(data, root)
	if err != nil {
		return notChecked(tool, "%v", err)
	}
	return done(tool, findings, engine.CategorySecret)
}

// gitleaksLeak holds only the report fields Shipwise uses. Secret and Match are deliberately absent
// so a secret value can never be copied into a Finding, even if a report was written unredacted.
type gitleaksLeak struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	StartColumn int    `json:"StartColumn"`
}

func parseGitleaks(data []byte, root string) ([]engine.Finding, error) {
	// An empty report is not "no secrets": gitleaks writes [] for that. Treat it as a failure.
	var leaks []gitleaksLeak
	if err := json.Unmarshal(data, &leaks); err != nil {
		return nil, fmt.Errorf("unreadable gitleaks report: %v", err)
	}
	findings := make([]engine.Finding, 0, len(leaks))
	for _, l := range leaks {
		file := relPath(root, l.File)
		title := l.Description
		if title == "" {
			title = l.RuleID
		}
		findings = append(findings, engine.Finding{
			ID:       fmt.Sprintf("gitleaks|%s|%s:%d", l.RuleID, file, l.StartLine),
			Tool:     "gitleaks",
			RuleID:   l.RuleID,
			Title:    "Hard-coded secret: " + title,
			Risk:     "Anyone who can read this code, a copy of it or its git history can use this credential to access the service it unlocks.",
			Solution: "Revoke and rotate the credential now, remove it from the code (and from git history), and load it at runtime from an environment variable or a secret manager.",
			Severity: engine.SeverityHigh,
			Category: engine.CategorySecret,
			Location: engine.Location{File: file, Line: l.StartLine, Column: l.StartColumn},
			CWE:      []string{"CWE-798"},
			OWASP:    []string{"A07:2021"},
		})
	}
	return findings, nil
}
