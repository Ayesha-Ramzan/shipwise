package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/fixproof"
)

func Test(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "terminal", "report format: terminal or json")
	timeout := fs.Duration("timeout", fixproof.DefaultCommandTimeout, "time limit per suite")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: shipwise test [flags] [path]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	if (*format != "terminal" && *format != "json") || *timeout <= 0 {
		fmt.Fprintln(stderr, "shipwise test: expected terminal or json and a positive --timeout")
		return ExitUsage
	}
	p, ok := commandProject("test", fs.Args(), stderr)
	if !ok {
		return ExitUsage
	}
	steps := fixproof.RunTestSuites(ctx, p.Root, *timeout)
	if len(steps) == 0 {
		steps = []fixproof.Step{{Name: "tests", Status: engine.StatusNotChecked, Reason: "no supported suite detected", Passed: -1, Failed: -1}}
	}
	if *format == "json" {
		if err := json.NewEncoder(stdout).Encode(struct {
			Tests []fixproof.Step `json:"tests"`
		}{Tests: steps}); err != nil {
			fmt.Fprintf(stderr, "shipwise test: writing report: %v\n", err)
			return ExitUsage
		}
	} else {
		for _, step := range steps {
			printStep(stdout, step)
		}
	}
	for _, step := range steps {
		if step.Status == engine.StatusFail || ctx.Err() != nil {
			return ExitFindings
		}
	}
	return ExitOK
}
