package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/detect"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Scan implements `shipwise scan [--timeout d] [path]`. It takes the scanners as a parameter so
// tests do not depend on the global registry. The plain text output is temporary: the report
// module replaces it.
func Scan(ctx context.Context, args []string, scanners []engine.Scanner, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", engine.DefaultTimeout, "per-scanner time limit; a scanner that runs longer is reported as not checked")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "shipwise scan: expected at most one path, got %d\n", fs.NArg())
		return ExitUsage
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "shipwise scan: --timeout must be positive")
		return ExitUsage
	}
	root := "."
	if fs.NArg() == 1 {
		root = fs.Arg(0)
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		fmt.Fprintf(stderr, "shipwise scan: %q is not a readable directory\n", root)
		return ExitUsage
	}

	project := detect.Detect(root)
	results := engine.RunWithTimeout(ctx, project, scanners, *timeout)
	var all []engine.Finding
	for _, r := range results {
		all = append(all, r.Findings...)
	}
	findings := engine.Dedupe(all)
	card := engine.Score(results)

	printSummary(stdout, project, len(scanners), findings, card)

	for _, f := range findings {
		if f.Severity >= engine.SeverityHigh {
			return ExitFindings
		}
	}
	return ExitOK
}

func printSummary(w io.Writer, p engine.Project, registered int, findings []engine.Finding, card engine.Scorecard) {
	fmt.Fprintf(w, "shipwise scan %s\n", p.Root)
	fmt.Fprintf(w, "Stack: languages %s; frameworks %s\n", list(p.Languages), list(p.Frameworks))

	o := card.Overall
	fmt.Fprintf(w, "Checks: %d ran of %d registered — %d pass, %d fail, %d not checked\n",
		o.Total(), registered, o.Pass, o.Fail, o.NotChecked)
	if pct, ok := o.Percent(); ok {
		fmt.Fprintf(w, "Score: %d/100 (%d%% of known checks pass; not checked counts as not passing)\n", pct, pct)
	} else {
		fmt.Fprintln(w, "Score: not available — no checks ran, so nothing was checked")
	}
	cats := make([]engine.Category, 0, len(card.Categories))
	for c := range card.Categories {
		cats = append(cats, c)
	}
	slices.Sort(cats)
	for _, c := range cats {
		t := card.Categories[c]
		pct, _ := t.Percent()
		fmt.Fprintf(w, "  %-11s %3d/100  (%d pass, %d fail, %d not checked)\n", c, pct, t.Pass, t.Fail, t.NotChecked)
	}

	fmt.Fprintf(w, "\nFindings: %d\n", len(findings))
	for _, f := range findings {
		fmt.Fprintf(w, "  [%s] %s  %s (%s %s)\n", f.Severity, f.Location, f.Title, f.Tool, f.RuleID)
	}

	fmt.Fprintln(w, "\nNot checked:")
	if registered == 0 {
		fmt.Fprintln(w, "  everything — no scanners are installed in this build")
	}
	for _, s := range card.NotChecked {
		fmt.Fprintf(w, "  - %s: %s\n", s.Tool, s.Reason)
	}
	if registered > 0 && len(card.NotChecked) == 0 {
		fmt.Fprintln(w, "  none")
	}
}

func list(xs []string) string {
	if len(xs) == 0 {
		return "none detected"
	}
	return strings.Join(xs, ", ")
}
