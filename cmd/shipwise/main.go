// Command shipwise finds and fixes bugs and security problems and proves every fix with tests.
package main

import (
	"os"

	"github.com/Ayesha-Ramzan/shipwise/internal/cli"
	// Scanner modules register themselves with engine.Register in init(); blank-import them here.
	_ "github.com/Ayesha-Ramzan/shipwise/internal/scanners"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(cli.Main(version, os.Args[1:], os.Stdout, os.Stderr))
}
