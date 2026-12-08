//go:build !unix

package fixproof

import "os/exec"

// Without process groups only the direct child is killed on timeout (exec.CommandContext's
// default); WaitDelay still bounds how long a surviving grandchild can hold the pipes.
func setProcessGroup(*exec.Cmd)  {}
func killProcessGroup(*exec.Cmd) {}
