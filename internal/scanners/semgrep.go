package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/toolchain"
)

// Semgrep finds security bugs in source code with the Semgrep OSS engine and the public
// p/default rule pack.
type Semgrep struct {
	ensure ensureFunc
	run    runFunc
}

// NewSemgrep returns the Semgrep scanner. Semgrep has no verifiable standalone binary, so the
// toolchain only resolves it from PATH when the user opted in (SHIPWISE_USE_PATH_TOOLS=1);
// otherwise the result is not_checked with an install hint.
func NewSemgrep() *Semgrep { return &Semgrep{ensure: defaultEnsure, run: runArgv} }

func (s *Semgrep) Name() string { return "semgrep" }

// Applies when stack detection found any language semgrep's rules cover.
func (s *Semgrep) Applies(p engine.Project) bool { return len(p.Languages) > 0 }

func (s *Semgrep) Scan(ctx context.Context, p engine.Project) engine.Result {
	const tool = "semgrep"
	if engine.ScanOptionsFrom(ctx).Offline {
		return engine.Result{Tool: tool, Status: engine.StatusNotChecked,
			Reason: "offline mode: the registry rule pack requires --online", Categories: []engine.Category{engine.CategorySecurity}}
	}
	root, err := absRoot(p.Root)
	if err != nil {
		return notChecked(tool, "cannot resolve project root: %v", err)
	}
	bin, err := s.ensure(ctx, tool)
	if errors.Is(err, toolchain.ErrNoVerifiedBuild) {
		return notChecked(tool, "%s", toolchain.Pins[tool].InstallHint)
	}
	if err != nil {
		return notChecked(tool, "semgrep not available: %v", err)
	}
	// p/default is downloaded from the public Semgrep registry; only the rule pack comes in,
	// no code goes out. Not --config auto: it requires metrics, which send project data.
	// --metrics=off and --disable-version-check stop the remaining phone-home traffic.
	args := []string{
		"scan",
		"--config", "p/default",
		"--json",
		"--metrics=off",
		"--disable-version-check",
		"--quiet",
		root,
	}
	stdout, stderr, code, err := s.run(ctx, command{bin: bin, args: args, dir: root})
	if err != nil {
		return notChecked(tool, "semgrep did not finish: %v", err)
	}
	// Without --error, semgrep exits 0 whether or not it found something; anything else is a
	// failure (bad config, rules not downloadable, crash).
	if code != 0 {
		return notChecked(tool, "semgrep exited with code %d: %s", code, stderrTail(stderr))
	}
	findings, err := parseSemgrep(stdout, root)
	if err != nil {
		return notChecked(tool, "%v", err)
	}
	return done(tool, findings, engine.CategorySecurity)
}

type semgrepOutput struct {
	Results *[]struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
			Col  int `json:"col"`
		} `json:"start"`
		Extra struct {
			Message  string `json:"message"`
			Severity string `json:"severity"`
			// "lines" holds the matched source code; it is deliberately not decoded so user code
			// never ends up in a Finding (and from there in a report or an LLM prompt).
			Metadata struct {
				CWE        stringList `json:"cwe"`
				OWASP      stringList `json:"owasp"`
				Category   string     `json:"category"`
				References stringList `json:"references"`
				// Shipwise's own rule packs (internal/checks/guard/rules) name the rule id and
				// severity to report: semgrep prefixes check_id with the config path, and its
				// ERROR/WARNING/INFO labels cannot express critical.
				ShipwiseID       string `json:"shipwise-id"`
				ShipwiseSeverity string `json:"shipwise-severity"`
			} `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
}

// stringList accepts both "x" and ["x", "y"]: registry rules use either form for cwe/owasp.
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*l = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*l = many
	return nil
}

func parseSemgrep(data []byte, root string) ([]engine.Finding, error) {
	var out semgrepOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("unreadable semgrep report: %v", err)
	}
	if out.Results == nil {
		return nil, fmt.Errorf("unreadable semgrep report: no results field")
	}
	findings := make([]engine.Finding, 0, len(*out.Results))
	for _, r := range *out.Results {
		file := relPath(root, r.Path)
		md := r.Extra.Metadata
		cat := engine.CategorySecurity
		if md.Category != "" && md.Category != "security" {
			cat = engine.CategoryBug
		}
		title := strings.TrimSpace(strings.SplitN(r.Extra.Message, "\n", 2)[0])
		if title == "" {
			title = r.CheckID
		}
		solution := "Apply the fix the rule message describes."
		if len(md.References) > 0 {
			solution += " See " + md.References[0]
		}
		ruleID, severity := r.CheckID, semgrepSeverity(r.Extra.Severity)
		if md.ShipwiseID != "" {
			ruleID = md.ShipwiseID
			if md.ShipwiseSeverity != "" {
				severity = engine.ParseSeverity(md.ShipwiseSeverity)
			}
			// Our messages are short paragraphs: the first sentence is the title, the whole
			// message is the risk.
			if first, _, ok := strings.Cut(title, ". "); ok {
				title = first
			}
			solution = "Read the flagged code and confirm why the tool needs this; if it is not explained, do not install or enable it."
		}
		findings = append(findings, engine.Finding{
			ID:       fmt.Sprintf("semgrep|%s|%s:%d:%d", ruleID, file, r.Start.Line, r.Start.Col),
			Tool:     "semgrep",
			RuleID:   ruleID,
			Title:    title,
			Risk:     strings.TrimSpace(r.Extra.Message),
			Solution: solution,
			Severity: severity,
			Category: cat,
			Location: engine.Location{File: file, Line: r.Start.Line, Column: r.Start.Col},
			CWE:      prefixes(md.CWE, ':'),
			OWASP:    prefixes(md.OWASP, ' '),
		})
	}
	return findings, nil
}

func semgrepSeverity(label string) engine.Severity {
	switch label {
	case "ERROR":
		return engine.SeverityHigh
	case "WARNING":
		return engine.SeverityMedium
	case "INFO":
		return engine.SeverityLow
	}
	return engine.ParseSeverity(label) // newer CRITICAL/HIGH/MEDIUM/LOW labels; unknown → medium
}

// prefixes keeps the id part of labels like "CWE-89: Improper Neutralization…" or
// "A03:2021 - Injection", so findings from different tools compare equal.
func prefixes(labels []string, sep byte) []string {
	if len(labels) == 0 {
		return nil
	}
	out := make([]string, 0, len(labels))
	for _, l := range labels {
		l = strings.TrimSpace(l)
		if i := strings.IndexByte(l, sep); i > 0 {
			l = l[:i]
		}
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}
