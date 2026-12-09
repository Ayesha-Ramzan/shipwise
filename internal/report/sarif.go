package report

import (
	"encoding/json"
	"io"
	"path/filepath"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// SARIFVersion and SARIFSchema identify the format written by WriteSARIF.
const (
	SARIFVersion = "2.1.0"
	SARIFSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
)

// The types below are the subset of SARIF 2.1.0 that Shipwise writes. Field names and nesting
// follow the OASIS spec; optional properties are omitted when empty.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  map[string]any    `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name,omitempty"`
	ShortDescription     *sarifText     `json:"shortDescription,omitempty"`
	Help                 *sarifText     `json:"help,omitempty"`
	DefaultConfiguration *sarifConfig   `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any `json:"properties,omitempty"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	RuleIndex  int             `json:"ruleIndex"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

// WriteSARIF writes the scan as SARIF 2.1.0 (for GitHub code scanning and other viewers).
//
// Mapping: ruleId is "tool/rule_id" so two tools with the same rule name never merge; level is
// critical and high → error, medium → warning, low and info → note. A check that did not run is
// written as a warning notification on the invocation, so SARIF cannot make a scan look cleaner
// than it was. The file is never a claim that the code is fine: an empty results list only means
// the checks that ran found nothing.
func WriteSARIF(w io.Writer, p engine.Project, results []engine.Result, card engine.Scorecard, opts Options) error {
	r := Build(p, results, card, opts)

	run := sarifRun{
		Tool:    sarifTool{Driver: sarifDriver{Name: "Shipwise", Version: opts.ToolVersion, Rules: []sarifRule{}}},
		Results: []sarifResult{},
		Properties: map[string]any{
			"scoreLabel": ScoreLabel,
			"checks": map[string]int{
				"ran": r.Summary.Ran, "pass": r.Summary.Pass, "fail": r.Summary.Fail, "notChecked": r.Summary.NotChecked,
			},
		},
	}
	if pct := r.Score.Overall.Percent; pct != nil {
		run.Properties["scorePercentOf100"] = *pct
	}

	ruleIndex := map[string]int{}
	for _, f := range r.Findings {
		id := sarifRuleID(f)
		idx, ok := ruleIndex[id]
		if !ok {
			idx = len(run.Tool.Driver.Rules)
			ruleIndex[id] = idx
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRuleFor(id, f))
		}

		res := sarifResult{
			RuleID:    id,
			RuleIndex: idx,
			Level:     sarifLevel(f.rank()),
			Message:   sarifText{Text: sarifMessage(f)},
			Properties: map[string]any{
				"tool": f.Tool, "category": f.Category, "severity": f.Severity,
				"findingId": f.ID, "fixStatus": f.Fix.Status,
			},
		}
		if len(f.CWE) > 0 {
			res.Properties["cwe"] = f.CWE
		}
		if len(f.OWASP) > 0 {
			res.Properties["owasp"] = f.OWASP
		}
		if f.Remedy != nil {
			res.Properties["remedy"] = f.Remedy
		}
		if loc, ok := sarifLocationFor(f.Location, r.Project.Root); ok {
			res.Locations = []sarifLocation{loc}
		}
		run.Results = append(run.Results, res)
	}

	inv := sarifInvocation{ExecutionSuccessful: true}
	for _, s := range r.NotChecked {
		inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, sarifNotification{
			Level:   "warning",
			Message: sarifText{Text: "not checked: " + s.Tool + ": " + s.Reason},
		})
	}
	run.Invocations = []sarifInvocation{inv}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(sarifLog{Schema: SARIFSchema, Version: SARIFVersion, Runs: []sarifRun{run}})
}

func sarifRuleID(f Finding) string {
	rule := f.RuleID
	if rule == "" {
		rule = "unknown"
	}
	if f.Tool == "" {
		return rule
	}
	return f.Tool + "/" + rule
}

func sarifRuleFor(id string, f Finding) sarifRule {
	rule := sarifRule{
		ID:                   id,
		Name:                 f.RuleID,
		DefaultConfiguration: &sarifConfig{Level: sarifLevel(f.rank())},
		Properties:           map[string]any{"category": f.Category},
	}
	if f.Title != "" {
		rule.ShortDescription = &sarifText{Text: f.Title}
	}
	if f.Solution != "" {
		rule.Help = &sarifText{Text: f.Solution}
	}
	tags := append([]string{string(f.Category)}, f.CWE...)
	rule.Properties["tags"] = append(tags, f.OWASP...)
	// GitHub ranks only security alerts by this number, so a lint-style "bug" must not carry it.
	switch f.Category {
	case engine.CategorySecurity, engine.CategorySecret, engine.CategoryDependency:
		rule.Properties["security-severity"] = securitySeverity[f.rank()]
	}
	return rule
}

// securitySeverity is the CVSS-like 0–10 score (as a string, per GitHub) for each severity word.
var securitySeverity = map[engine.Severity]string{
	engine.SeverityCritical: "9.5",
	engine.SeverityHigh:     "8.0",
	engine.SeverityMedium:   "5.0",
	engine.SeverityLow:      "3.0",
	engine.SeverityInfo:     "0.0",
}

func sarifLevel(s engine.Severity) string {
	switch {
	case s >= engine.SeverityHigh:
		return "error"
	case s == engine.SeverityMedium:
		return "warning"
	}
	return "note"
}

// sarifMessage is the result text: SARIF requires one, and viewers show it first, so it carries the
// problem and, when known, the risk and the fix.
func sarifMessage(f Finding) string {
	var b strings.Builder
	b.WriteString(orMissing(f.Title, "untitled finding"))
	if f.Risk != "" {
		b.WriteString(" Risk: " + f.Risk)
	}
	if f.Solution != "" {
		b.WriteString(" Solution: " + f.Solution)
	}
	return b.String()
}

// sarifLocationFor returns false when the finding has no file: SARIF allows a result without a
// location, and an empty uri would be invalid.
func sarifLocationFor(l engine.Location, root string) (sarifLocation, bool) {
	if l.File == "" {
		return sarifLocation{}, false
	}
	uri := filepath.ToSlash(l.File)
	art := sarifArtifact{URI: uri, URIBaseID: "%SRCROOT%"}
	if filepath.IsAbs(l.File) {
		// An absolute path is made relative to the project when it lives there; otherwise it stays a
		// file URI. A bare "/x" is not a valid relative reference.
		if rel, err := filepath.Rel(root, l.File); err == nil && !strings.HasPrefix(rel, "..") {
			art.URI = filepath.ToSlash(rel)
		} else {
			art = sarifArtifact{URI: "file://" + uri}
		}
	}
	phys := sarifPhysical{ArtifactLocation: art}
	if l.Line >= 1 {
		phys.Region = &sarifRegion{StartLine: l.Line}
		if l.Column >= 1 {
			phys.Region.StartColumn = l.Column
		}
	}
	return sarifLocation{PhysicalLocation: phys}, true
}
