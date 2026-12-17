package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Ayesha-Ramzan/shipwise/internal/detect"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

// Scan implements `shipwise scan [--format terminal|json] [--output file] [--timeout d] [path]`.
// It takes the scanners as a parameter so tests do not depend on the global registry.
func Scan(ctx context.Context, args []string, scanners []engine.Scanner, stdout, stderr io.Writer) int {
	return scanCommand(ctx, "scan", "", args, scanners, stdout, stderr)
}

func scanCommand(ctx context.Context, command, version string, args []string, scanners []engine.Scanner, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "terminal", "report format: terminal, json, html, markdown or sarif")
	output := fs.String("output", "", "write the report to this file instead of stdout")
	timeout := fs.Duration("timeout", engine.DefaultTimeout, "per-scanner time limit; a scanner that runs longer is reported as not checked")
	offline := fs.Bool("offline", false, "use only local scan tools and data (the default)")
	online := fs.Bool("online", false, "allow scanner and advisory downloads")
	history := fs.Bool("history", false, "also scan Git history for secrets")
	jobs := fs.Int("jobs", engine.DefaultJobs, "maximum concurrent scanners")
	var base *string
	if command == "review" {
		base = fs.String("base", "HEAD", "commit to compare the working tree against")
	}
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: shipwise %s [flags] [path]\n", command)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	render := reportRenderer(*format)
	if render == nil {
		fmt.Fprintf(stderr, "shipwise %s: --format must be terminal, json, html, markdown or sarif, got %q\n", command, *format)
		return ExitUsage
	}
	if *online && *offline {
		fmt.Fprintln(stderr, "shipwise: --online and --offline cannot be combined")
		return ExitUsage
	}
	if *history && command != "scan" {
		fmt.Fprintln(stderr, "shipwise: --history is supported by scan; Git history has no working-tree diff lines")
		return ExitUsage
	}
	if *timeout <= 0 || *jobs <= 0 {
		fmt.Fprintf(stderr, "shipwise %s: --timeout and --jobs must be positive\n", command)
		return ExitUsage
	}
	project, ok := commandProject(command, fs.Args(), stderr)
	if !ok {
		return ExitUsage
	}
	ctx = engine.WithScanOptions(ctx, engine.ScanOptions{Offline: !*online, Jobs: *jobs, History: *history})
	var results []engine.Result
	switch command {
	case "review":
		results = reviewResults(ctx, project, scanners, *timeout, *base)
	case "deploy":
		results = engine.RunWithTimeout(ctx, project, scanners, *timeout)
		if len(results) == 0 {
			results = []engine.Result{{Tool: "deploy", Status: engine.StatusNotChecked,
				Categories: []engine.Category{engine.CategoryDeploy}, Reason: "no deploy readiness check applies to this project"}}
		}
	default:
		results = engine.RunWithTimeout(ctx, project, scanners, *timeout)
	}
	card := engine.Score(results)

	out, color := stdout, *format == "terminal" && wantColor(stdout)
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			fmt.Fprintf(stderr, "shipwise %s: cannot write report: %v\n", command, err)
			return ExitUsage
		}
		defer f.Close()
		out, color = f, false
	}
	ready := card.Overall.Pass > 0 && card.Overall.Fail == 0 && card.Overall.NotChecked == 0
	if command == "deploy" && *format == "terminal" {
		verdict := "NO-GO"
		if ready {
			verdict = "GO"
		}
		fmt.Fprintf(out, "Deploy readiness: %s\n\n", verdict)
	}
	if err := render(out, project, results, card, report.Options{Color: color, ToolVersion: version}); err != nil {
		fmt.Fprintf(stderr, "shipwise %s: writing report: %v\n", command, err)
		return ExitUsage
	}
	if *output != "" {
		fmt.Fprintf(stdout, "Report written to %s\n", *output)
	}
	if command == "deploy" && !ready {
		return ExitFindings
	}

	for _, r := range results {
		for _, f := range r.Findings {
			if f.Severity >= engine.SeverityHigh {
				return ExitFindings
			}
		}
	}
	return ExitOK
}

func reportRenderer(format string) func(io.Writer, engine.Project, []engine.Result, engine.Scorecard, report.Options) error {
	switch format {
	case "terminal":
		return report.Terminal
	case "json":
		return report.JSON
	case "html":
		return report.WriteHTML
	case "markdown", "md":
		return report.Markdown
	case "sarif":
		return report.WriteSARIF
	default:
		return nil
	}
}

func commandProject(command string, paths []string, stderr io.Writer) (engine.Project, bool) {
	if len(paths) > 1 {
		fmt.Fprintf(stderr, "shipwise %s: expected at most one path, got %d\n", command, len(paths))
		return engine.Project{}, false
	}
	root := "."
	if len(paths) == 1 {
		root = paths[0]
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		fmt.Fprintf(stderr, "shipwise %s: %q is not a readable directory\n", command, root)
		return engine.Project{}, false
	}
	return detect.Detect(root), true
}

// wantColor follows https://no-color.org: colors only on a terminal, and never when NO_COLOR is set
// to a non-empty value. Pipes, files and CI logs get plain text.
func wantColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
