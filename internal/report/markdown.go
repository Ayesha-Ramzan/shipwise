package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Markdown renders the same ranked findings and coverage as the terminal report.
func Markdown(w io.Writer, p engine.Project, results []engine.Result, card engine.Scorecard, opts Options) error {
	r := Build(p, results, card, opts)
	var body strings.Builder
	fmt.Fprintf(&body, "# Shipwise scan report\n\nProject **%s**\n\n", markdownText(r.Project.Root))
	fmt.Fprintf(&body, "Score %s · %d passed · %d failed · %d skipped\n\n", scoreText(&r.Score.Overall), r.Summary.Pass, r.Summary.Fail, r.Summary.NotChecked)
	fmt.Fprintf(&body, "## Findings (%d)\n", len(r.Findings))
	if r.Summary.Ran == 0 {
		body.WriteString("\nNo checks completed.\n")
	} else if len(r.Findings) == 0 {
		body.WriteString("\nNo findings reported by completed checks.\n")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&body, "\n### %s · %s\n\n", strings.ToUpper(f.Severity), markdownText(f.Title))
		fmt.Fprintf(&body, "- **Location** %s\n- **Check** %s · %s · %s\n", markdownText(f.Location.String()), markdownText(f.Tool), markdownText(f.RuleID), f.Category)
		fmt.Fprintf(&body, "- **ID** %s\n- **Risk** %s\n- **Suggested fix** %s\n- **Status** %s\n",
			markdownText(f.ID), markdownText(f.Risk), markdownText(f.Solution), markdownText(fixLabel(f.Fix.Status, false)))
	}
	if len(r.NotChecked) > 0 {
		body.WriteString("\n## Skipped checks\n\n")
		for _, s := range r.NotChecked {
			fmt.Fprintf(&body, "- **%s** %s\n", markdownText(s.Tool), markdownText(s.Reason))
		}
	}
	showNotes := true
	for _, check := range r.Checks {
		if check.Status == engine.StatusNotChecked || check.Reason == "" {
			continue
		}
		if showNotes {
			body.WriteString("\n## Check notes\n\n")
			showNotes = false
		}
		fmt.Fprintf(&body, "- **%s** %s\n", markdownText(check.Tool), markdownText(check.Reason))
	}
	_, err := io.WriteString(w, body.String())
	return err
}

func markdownText(s string) string {
	const special = "&<>[]()!*_`#|~\\"
	var out strings.Builder
	for _, ch := range s {
		switch {
		case ch == '\n' || ch == '\r' || ch == '\t':
			out.WriteByte(' ')
		case ch < ' ' || ch == 127:
			continue
		case strings.ContainsRune(special, ch):
			fmt.Fprintf(&out, "&#%d;", ch)
		default:
			out.WriteRune(ch)
		}
	}
	return out.String()
}
