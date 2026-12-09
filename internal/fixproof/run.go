package fixproof

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

// maxOutput bounds what one command's output may cost in memory; go test -json on a large repo can
// produce a lot. Parsing uses what was kept, so counts may become unknown, never wrong.
const maxOutput = 16 << 20

// cmdResult is how one command ended. Err is set only when it did not run to an exit status:
// not found, killed by a signal (a crash), or cancelled/timed out (Ctx says which).
type cmdResult struct {
	Exit     int
	Output   []byte // stdout and stderr interleaved, capped at maxOutput
	Err      error
	Ctx      error // context.DeadlineExceeded or context.Canceled when that is why it stopped
	Duration time.Duration
}

// runArgv runs the user's own toolchain (decision #22: from PATH, argv only, never a shell). The
// command gets its own process group, which is killed as a whole on timeout or cancel: npm and
// pytest spawn children that would otherwise keep running and hold the output pipe open.
func runArgv(ctx context.Context, dir string, env []string, argv ...string) cmdResult {
	start := time.Now()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var out capped
	cmd.Stdout, cmd.Stderr = &out, &out
	setProcessGroup(cmd)
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	killProcessGroup(cmd) // stragglers (a test server left running) die with the command

	r := cmdResult{Output: out.Bytes(), Duration: time.Since(start), Exit: -1}
	if ctx.Err() != nil {
		r.Ctx, r.Err = ctx.Err(), ctx.Err()
		return r
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
		r.Exit = 0
	case errors.As(err, &ee) && ee.Exited():
		r.Exit = ee.ExitCode()
	default:
		r.Err = err // not found, or killed by a signal: a crash, not an answer
	}
	return r
}

// capped is a bytes.Buffer that silently stops growing at maxOutput.
type capped struct{ bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if room := maxOutput - c.Len(); room > 0 {
		if len(p) > room {
			c.Buffer.Write(p[:room])
		} else {
			c.Buffer.Write(p)
		}
	}
	return len(p), nil
}

// tail keeps the end of a command's output, where failures are reported, for the outcome.
func tail(b []byte, n int) string {
	if len(b) > n {
		return "…" + string(b[len(b)-n:])
	}
	return string(b)
}
