// Command shipwise finds and fixes bugs and security problems and proves every fix with tests.
package main

import (
	"fmt"
	"io"
	"os"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `shipwise: ship with proof, not hope

Usage:
  shipwise <command>

Commands:
  version   print the version

Coming next (see PLAN.md): scan, fix, review, test, explain, deploy, init, mcp
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "shipwise %s\n", version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "shipwise: unknown command %q\n\n%s", args[0], usage)
	return 2
}
