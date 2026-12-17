// Package cli wires the shipwise commands. cmd/shipwise only forwards os.Args here, so every
// command is testable with plain writers.
package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/deploy"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/initcmd"
	"github.com/Ayesha-Ramzan/shipwise/internal/mcp"
)

// Exit codes. 1 is reserved for "the scan found high or critical problems", so CI can gate on it.
const (
	ExitOK       = 0
	ExitFindings = 1
	ExitUsage    = 2
)

const usage = `shipwise: ship with proof, not hope

Usage:
  shipwise <command> [flags]

Commands:
  scan [path]   detect the stack, run every applicable check, print findings and score
  review [path] report findings on lines changed against HEAD or --base
  test [path]   run the project's existing test suites; --baseline writes smoke tests via your agent
  explain       explain a finding ID or rule ID from a fresh scan
  deploy [path] check deploy readiness without deploying
  health URL    check the HTTP status of one local health endpoint
  fix           apply a change and keep it only if build, tests and re-scan pass
                (--patch file.diff [--finding ID] [--yes] [--quick|--deep] [--recover])
  guard [target]
                check an agent config, or a local MCP server or skill folder, before you trust
                it; with no target, the configs of this project and user (--online, --live, --format)
  guard lock [path]
                record a reviewed tools.json for change detection
  registry build
                scan a package list and write the Guard registry page
                (--list packages.json --out dir [--online] [--hold-days 30])
  mcp           run the MCP server on stdin/stdout for coding agents (--root dir, repeatable)
  init          connect Shipwise to your coding agents: MCP config, skills, rules (--dry-run, --yes)
  version       print the version

`

// Main runs one shipwise invocation and returns its exit code.
func Main(version string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	if args[0] == sandboxCommand {
		// Internal: `guard --live` re-executes this binary as the sandbox helper.
		return guardSandboxExec(stderr)
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "shipwise %s\n", version)
		return ExitOK
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return ExitOK
	case "scan", "review", "deploy", "test", "explain", "health":
		// Ctrl-C cancels running scanners; they then report not_checked instead of vanishing.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		switch args[0] {
		case "health":
			return health(ctx, args[1:], stdout, stderr)
		case "test":
			return Test(ctx, args[1:], os.Stdin, stdout, stderr)
		case "explain":
			return Explain(ctx, args[1:], engine.Registered(), stdout, stderr)
		case "deploy":
			return scanCommand(ctx, "deploy", version, args[1:], []engine.Scanner{deploy.New()}, stdout, stderr)
		default:
			return scanCommand(ctx, args[0], version, args[1:], engine.Registered(), stdout, stderr)
		}
	case "fix":
		// Ctrl-C cancels verification, which then restores the files. The handler stays installed
		// until Fix returns, so a second Ctrl-C cannot kill the process mid-restore.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return Fix(ctx, args[1:], engine.Registered(), os.Stdin, stdout, stderr)
	case "guard":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return Guard(ctx, args[1:], DefaultGuardDeps(), stdout, stderr)
	case "registry":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return Registry(ctx, args[1:], DefaultRegistryDeps(), stdout, stderr)
	case "mcp":
		// The protocol owns stdin/stdout; mcp.Main logs to stderr only.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return mcp.Main(ctx, version, args[1:], engine.Registered(), runMCPGuard, stderr)
	case "init":
		return initcmd.Main(args[1:], os.Stdin, stdout, stderr)
	}
	fmt.Fprintf(stderr, "shipwise: unknown command %q\n\n%s", args[0], usage)
	return ExitUsage
}
