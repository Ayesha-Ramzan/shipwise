package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Biome lints JavaScript and TypeScript.
type Biome struct {
	ensure ensureFunc
	run    runFunc
}

// NewBiome returns the Biome scanner backed by the pinned, verified binary.
func NewBiome() *Biome { return &Biome{ensure: defaultEnsure, run: runArgv} }

func (b *Biome) Name() string { return "biome" }

func (b *Biome) Applies(p engine.Project) bool {
	return hasLanguage(p, "javascript") || hasLanguage(p, "typescript")
}

func (b *Biome) Scan(ctx context.Context, p engine.Project) engine.Result {
	const tool = "biome"
	root, err := absRoot(p.Root)
	if err != nil {
		return notChecked(tool, "cannot resolve project root: %v", err)
	}
	bin, err := b.ensure(ctx, tool)
	if err != nil {
		return notChecked(tool, "biome not available: %v", err)
	}
	// Biome finds biome.json from its working directory, not from the path argument, so it runs
	// in the project root to honour the project's own config. No --write: lint only, nothing
	// in the user's tree changes. --max-diagnostics=none: the default (20) silently drops the rest.
	args := []string{
		"lint",
		"--reporter=json",
		"--max-diagnostics=none",
		root,
	}
	stdout, stderr, code, err := b.run(ctx, command{bin: bin, args: args, dir: root})
	if err != nil {
		return notChecked(tool, "biome did not finish: %v", err)
	}
	// Biome exits 1 both for "lint errors found" and for real failures (bad config, no files).
	// Only a parseable lint report decides which one it was.
	if code != 0 && code != 1 {
		return notChecked(tool, "biome exited with code %d: %s", code, stderrTail(stderr))
	}
	rep, err := parseBiome(stdout)
	if err != nil {
		return notChecked(tool, "%v (exit %d: %s)", err, code, stderrTail(stderr))
	}
	if rep.processed == 0 {
		return notChecked(tool, "biome processed no files (all ignored by its configuration?)")
	}
	if rep.toolError != "" {
		return notChecked(tool, "biome could not check every file: %s", rep.toolError)
	}
	diags := filterTailwind3Diagnostics(root, rep.diags)
	findings := biomeFindings(diags, root)
	if code == 1 && len(findings) == 0 && len(rep.diags) == len(diags) {
		return notChecked(tool, "biome reported errors but none could be parsed: %s", stderrTail(stderr))
	}
	return done(tool, findings, engine.CategoryBug)
}

type biomeDiagnostic struct {
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Category string `json:"category"`
	Location struct {
		Path  string `json:"path"`
		Start struct {
			Line   int `json:"line"`
			Column int `json:"column"`
		} `json:"start"`
	} `json:"location"`
}

type biomeReport struct {
	diags     []biomeDiagnostic
	processed int    // files biome actually looked at
	toolError string // first diagnostic that means biome itself failed on something
}

func parseBiome(data []byte) (biomeReport, error) {
	var out struct {
		Command *string `json:"command"`
		Summary *struct {
			Changed   int `json:"changed"`
			Unchanged int `json:"unchanged"`
		} `json:"summary"`
		Diagnostics []biomeDiagnostic `json:"diagnostics"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return biomeReport{}, fmt.Errorf("unreadable biome report: %v", err)
	}
	if out.Command == nil || *out.Command != "lint" || out.Summary == nil {
		return biomeReport{}, fmt.Errorf("unreadable biome report: not a lint summary")
	}
	rep := biomeReport{processed: out.Summary.Changed + out.Summary.Unchanged}
	for _, d := range out.Diagnostics {
		switch {
		case strings.HasPrefix(d.Category, "lint/"), d.Category == "parse":
			rep.diags = append(rep.diags, d)
		default:
			// configuration, internalError/*, IO errors: biome did not check something.
			if rep.toolError == "" {
				rep.toolError = fmt.Sprintf("%s: %s", d.Category, d.Message)
			}
		}
	}
	return rep, nil
}

func biomeFindings(diags []biomeDiagnostic, root string) []engine.Finding {
	findings := make([]engine.Finding, 0, len(diags))
	for _, d := range diags {
		file := relPath(root, d.Location.Path)
		rule := strings.TrimPrefix(d.Category, "lint/")
		cat := engine.CategoryBug
		if strings.HasPrefix(rule, "security/") {
			cat = engine.CategorySecurity
		}
		sev := biomeSeverity(d.Severity, cat)
		risk := "Likely bug or error-prone code that can hide a real mistake."
		solution := "Fix the code as the rule describes: https://biomejs.dev/linter/rules/"
		if d.Category == "parse" {
			sev = engine.SeverityHigh
			risk = "The file does not parse, so it fails to load or build."
			solution = "Fix the syntax error; no other check can analyse this file until it parses."
		} else if cat == engine.CategorySecurity {
			risk = "A pattern that commonly leads to a security vulnerability."
		}
		if name := ruleName(rule); d.Category != "parse" && name != "" {
			solution = "Fix the code as the rule describes: https://biomejs.dev/linter/rules/" + kebab(name)
		}
		findings = append(findings, engine.Finding{
			ID:       fmt.Sprintf("biome|%s|%s:%d:%d", rule, file, d.Location.Start.Line, d.Location.Start.Column),
			Tool:     "biome",
			RuleID:   rule,
			Title:    d.Message, // the rule id travels in RuleID; reports print it next to the title
			Risk:     risk,
			Solution: solution,
			Severity: sev,
			Category: cat,
			Location: engine.Location{File: file, Line: d.Location.Start.Line, Column: d.Location.Start.Column},
		})
	}
	return findings
}

func biomeSeverity(label string, cat engine.Category) engine.Severity {
	switch label {
	case "fatal", "error":
		if cat == engine.CategorySecurity {
			return engine.SeverityHigh
		}
		return engine.SeverityMedium
	case "warning":
		return engine.SeverityLow
	case "information", "info", "hint":
		return engine.SeverityInfo
	}
	return engine.SeverityMedium
}

// ruleName returns "noGlobalEval" from "security/noGlobalEval".
func ruleName(rule string) string {
	if i := strings.LastIndexByte(rule, '/'); i >= 0 {
		return rule[i+1:]
	}
	return ""
}

// kebab turns a Biome rule name into its docs slug: noGlobalEval → no-global-eval.
func kebab(s string) string {
	var b strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('-')
			}
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}
