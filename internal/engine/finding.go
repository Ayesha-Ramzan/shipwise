// Package engine holds the contract every Shipwise module builds on: the normalized Finding that
// each scanner returns, the Scanner interface, and the honest per-check status used by the score.
package engine

import (
	"context"
	"fmt"
)

// Severity orders findings; higher is worse.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// ParseSeverity maps a scanner's own label to a Severity. Unknown labels become medium rather than
// info, so an unfamiliar label from a tool upgrade can never hide a real problem.
func ParseSeverity(label string) Severity {
	switch label {
	case "critical", "CRITICAL", "error-critical":
		return SeverityCritical
	case "high", "HIGH", "error", "ERROR":
		return SeverityHigh
	case "medium", "MEDIUM", "moderate", "MODERATE", "warning", "WARNING":
		return SeverityMedium
	case "low", "LOW", "note", "NOTE":
		return SeverityLow
	case "info", "INFO", "none":
		return SeverityInfo
	}
	return SeverityMedium
}

// Category groups findings for the per-area score.
type Category string

const (
	CategorySecurity   Category = "security"
	CategorySecret     Category = "secret"
	CategoryDependency Category = "dependency"
	CategoryBug        Category = "bug"
	CategoryComplexity Category = "complexity"
	CategoryConfig     Category = "config"
	CategoryTest       Category = "test"
	CategoryDeploy     Category = "deploy"
)

// Location points at the code a finding is about. Line and Column are 1-based; 0 means unknown.
type Location struct {
	File   string `json:"file"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
}

func (l Location) String() string {
	if l.Line == 0 {
		return l.File
	}
	return fmt.Sprintf("%s:%d", l.File, l.Line)
}

// Finding is one problem, normalized from any scanner.
type Finding struct {
	ID       string   `json:"id"`       // stable: tool + rule + location, used for dedupe and ignore lists
	Tool     string   `json:"tool"`     // e.g. "gitleaks"
	RuleID   string   `json:"rule_id"`  // the tool's own rule id
	Title    string   `json:"title"`    // problem, one line
	Risk     string   `json:"risk"`     // what an attacker or a bug could do
	Solution string   `json:"solution"` // how to fix it
	Severity Severity `json:"severity"`
	Category Category `json:"category"`
	Location Location `json:"location"`
	Subject  string   `json:"subject,omitempty"` // distinguishes entities sharing a rule and location
	CWE      []string `json:"cwe,omitempty"`
	OWASP    []string `json:"owasp,omitempty"` // e.g. "A03:2021"
	// Remedy is set only when Shipwise can fix the finding deterministically. nil means no known
	// automatic fix; the Solution text is for humans and must never be parsed instead.
	Remedy *Remedy `json:"remedy,omitempty"`
}

// RemedyUpgrade bumps a dependency to the lowest version that fixes every grouped advisory.
const RemedyUpgrade = "upgrade"

// Remedy is a machine-readable fix (decision #22).
type Remedy struct {
	Kind      string `json:"kind"`      // RemedyUpgrade
	Ecosystem string `json:"ecosystem"` // OSV ecosystem name: "npm", "PyPI", "Go"
	Package   string `json:"package"`
	From      string `json:"from"`
	To        string `json:"to"`
}

// Key identifies a finding for dedupe: two tools reporting the same rule family at the same place.
func (f Finding) Key() string {
	key := fmt.Sprintf("%s|%s|%s", f.Category, f.Location, f.RuleID)
	if f.Subject != "" {
		key += "\x00" + f.Subject
	}
	return key
}

// CheckStatus is the honest outcome of one check. NotChecked must never be counted as a pass.
type CheckStatus string

const (
	StatusPass       CheckStatus = "pass"
	StatusFail       CheckStatus = "fail"
	StatusNotChecked CheckStatus = "not_checked"
)

// Result is what one scanner run produced.
type Result struct {
	Tool     string      `json:"tool"`
	Status   CheckStatus `json:"status"`
	Reason   string      `json:"reason,omitempty"` // why it was not checked, e.g. "gitleaks not installed"
	Findings []Finding   `json:"findings"`
	// Categories are the areas this check covers. They let a passing check (no findings, so no
	// finding categories) count toward its area's score. Finding categories are added on top.
	Categories []Category `json:"categories,omitempty"`
}

// Project is what stack detection learned about the code under scan.
type Project struct {
	DetectionNote string   `json:"detection_note,omitempty"`
	Root          string   `json:"root"`
	Languages     []string `json:"languages"`  // e.g. "javascript", "python"
	Frameworks    []string `json:"frameworks"` // e.g. "nextjs", "express", "prisma"
}

// Scanner is implemented by every wrapper in internal/scanners and every built-in check.
type Scanner interface {
	Name() string
	// Applies reports whether this scanner is relevant to the project; irrelevant scanners do not run.
	Applies(p Project) bool
	// Scan must return a Result with StatusNotChecked and a Reason instead of an error when the tool
	// is missing or crashes, so a failed tool can never make a scan look cleaner.
	Scan(ctx context.Context, p Project) Result
}
