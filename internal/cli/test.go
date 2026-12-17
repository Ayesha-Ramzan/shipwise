package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/baseline"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/fixproof"
)

func Test(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "terminal", "report format: terminal or json")
	timeout := fs.Duration("timeout", fixproof.DefaultCommandTimeout, "time limit per suite")
	baselineFlag := fs.Bool("baseline", false, "when no tests exist, have your coding agent write baseline smoke tests in a temporary copy; keep them only if they run and pass")
	agentName := fs.String("agent", "", "coding agent CLI for --baseline ("+strings.Join(baseline.AgentNames(), ", ")+"; default: auto-detect)")
	yes := fs.Bool("yes", false, "approve running the baseline agent and writing generated tests without asking (tests must still pass)")
	agentTimeout := fs.Duration("agent-timeout", 10*time.Minute, "time limit for the baseline agent")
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
	if (*format != "terminal" && *format != "json") || *timeout <= 0 || *agentTimeout <= 0 {
		fmt.Fprintln(stderr, "shipwise test: expected terminal or json and positive --timeout and --agent-timeout")
		return ExitUsage
	}
	if *agentName != "" {
		if _, ok := baseline.LookupAgent(*agentName); !ok {
			fmt.Fprintf(stderr, "shipwise test: unknown --agent %q (choose from %s)\n", *agentName, strings.Join(baseline.AgentNames(), ", "))
			return ExitUsage
		}
	}
	p, ok := commandProject("test", fs.Args(), stderr)
	if !ok {
		return ExitUsage
	}
	steps := fixproof.RunTestSuites(ctx, p.Root, *timeout)
	eligible := fixproof.BaselineEligible(steps)
	if len(steps) == 0 {
		steps = []fixproof.Step{{Name: "tests", Status: engine.StatusNotChecked, Reason: "no supported suite detected", Passed: -1, Failed: -1}}
	}
	hasTests := false
	for _, step := range steps {
		if step.Status == engine.StatusPass || step.Status == engine.StatusFail {
			hasTests = true
			break
		}
	}

	var rep *baselineReport
	explicitExit := -1
	if *baselineFlag && !hasTests && !eligible {
		rep = &baselineReport{Status: engine.StatusNotChecked, Reason: "existing test coverage could not be determined; see test results"}
	}
	if *baselineFlag && eligible && ctx.Err() == nil {
		promptOut := stdout
		if *format == "json" {
			promptOut = stderr
		}
		out := runBaseline(ctx, baselineOptions{
			root: p.Root, agent: *agentName, yes: *yes,
			timeout: *timeout, agentTimeout: *agentTimeout, stdin: stdin, promptOut: promptOut,
		})
		if out.usageErr != "" {
			fmt.Fprintf(stderr, "shipwise test: %s\n", out.usageErr)
			return ExitUsage
		}
		rep = &out.report
		if out.steps != nil {
			steps = out.steps
		}
		explicitExit = out.exit
	}

	if *format == "json" {
		if err := json.NewEncoder(stdout).Encode(struct {
			Tests    []fixproof.Step `json:"tests"`
			Baseline *baselineReport `json:"baseline,omitempty"`
		}{Tests: steps, Baseline: rep}); err != nil {
			fmt.Fprintf(stderr, "shipwise test: writing report: %v\n", err)
			return ExitUsage
		}
	} else {
		if rep != nil {
			printBaselineTest(stdout, *rep)
		}
		for _, step := range steps {
			printStep(stdout, step)
		}
	}
	if explicitExit >= 0 {
		return explicitExit
	}
	if rep != nil && rep.Status == engine.StatusFail {
		return ExitFindings
	}
	for _, step := range steps {
		if step.Status == engine.StatusFail || ctx.Err() != nil {
			return ExitFindings
		}
	}
	return ExitOK
}
