package cli

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/mcp"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

func Explain(ctx context.Context, args []string, scanners []engine.Scanner, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", engine.DefaultTimeout, "time limit per scanner")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: shipwise explain [flags] <finding-id|rule-id> [path]")
		fs.PrintDefaults()
	}
	online := fs.Bool("online", false, "allow scanner and advisory downloads")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	if fs.NArg() == 0 || fs.Arg(0) == "" || *timeout <= 0 {
		fs.Usage()
		return ExitUsage
	}
	p, ok := commandProject("explain", fs.Args()[1:], stderr)
	if !ok {
		return ExitUsage
	}
	ctx = engine.WithScanOptions(ctx, engine.ScanOptions{Offline: !*online})
	results := engine.RunWithTimeout(ctx, p, scanners, *timeout)
	rep := report.Build(p, results, engine.Score(results), report.Options{})
	findings := mcp.MatchingFindings(rep, fs.Arg(0), true)
	if len(findings) == 0 {
		fmt.Fprintf(stderr, "shipwise explain: no finding matching %q in this scan\n", fs.Arg(0))
		for _, skipped := range rep.NotChecked {
			fmt.Fprintf(stderr, "  %s not checked: %s\n", skipped.Tool, skipped.Reason)
		}
		return ExitFindings
	}
	for i, f := range findings {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		fmt.Fprintf(stdout, "[%s] %s\nProblem: %s\nRisk: %s\nSolution: %s\n", f.Severity, f.ID, f.Title, f.Risk, f.Solution)
	}
	return ExitOK
}
