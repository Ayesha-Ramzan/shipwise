//go:build unix

package cli

import (
	"os/exec"
	"syscall"
)

// killProcess kills the helper and everything it started (same process group).
func killProcess(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	_ = cmd.Process.Kill()
}
