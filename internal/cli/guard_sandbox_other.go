//go:build !linux

package cli

import (
	"fmt"
	"io"
	"os/exec"
)

// configureSandbox has no namespaces outside Linux; guardSandboxExec refuses to run.
func configureSandbox(cmd *exec.Cmd) {}

func guardSandboxExec(stderr io.Writer) int {
	fmt.Fprintln(stderr, "shipwise guard: --live needs Linux (user, mount and network namespaces)")
	return 125
}
