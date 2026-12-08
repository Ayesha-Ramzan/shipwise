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
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "terminal", "report format: terminal or json")
	output := fs.String("output", "", "write the report to this file instead of stdout")
	timeout := fs.Duration("timeout", engine.DefaultTimeout, "per-scanner time limit; a scanner that runs longer is reported as not checked")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "shipwise scan: expected at most one path, got %d\n", fs.NArg())
		return ExitUsage
	}
	if *format != "terminal" && *format != "json" {
		fmt.Fprintf(stderr, "shipwise scan: --format must be terminal or json, got %q\n", *format)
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
	card := engine.Score(results)

	out, color := stdout, *format == "terminal" && wantColor(stdout)
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			fmt.Fprintf(stderr, "shipwise scan: cannot write report: %v\n", err)
			return ExitUsage
		}
		defer f.Close()
		out, color = f, false
	}
	render := report.Terminal
	if *format == "json" {
		render = report.JSON
	}
	if err := render(out, project, results, card, report.Options{Color: color}); err != nil {
		fmt.Fprintf(stderr, "shipwise scan: writing report: %v\n", err)
		return ExitUsage
	}
	if *output != "" {
		fmt.Fprintf(stdout, "Report written to %s\n", *output)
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
