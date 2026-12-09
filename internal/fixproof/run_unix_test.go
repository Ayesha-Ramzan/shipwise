//go:build unix

package fixproof

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// TestHelperProcess is not a test: the tests below re-run the test binary with FIXPROOF_HELPER
// set, to get a child process that crashes or hangs on demand.
func TestHelperProcess(t *testing.T) {
	switch os.Getenv("FIXPROOF_HELPER") {
	case "":
		return
	case "crash":
		syscall.Kill(os.Getpid(), syscall.SIGKILL) // uncatchable: the Go runtime would turn SIGSEGV into exit 2
	case "hang-with-child":
		// A grandchild that inherits stdout: without a process-group kill it would keep the pipe
		// open after the direct child dies.
		c := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
		c.Env = append(os.Environ(), "FIXPROOF_HELPER=hang")
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		c.Start()
		time.Sleep(time.Hour)
	case "hang":
		time.Sleep(time.Hour)
	}
	os.Exit(0)
}

func helper(t *testing.T, mode string) command {
	t.Setenv("FIXPROOF_HELPER", mode)
	return command{name: "tests (helper)", argv: []string{os.Args[0], "-test.run=^TestHelperProcess$"}}
}

func TestRunStepCrashIsFail(t *testing.T) {
	st := runStep(context.Background(), t.TempDir(), time.Minute, helper(t, "crash"), nil)
	if st.Status != engine.StatusFail || !strings.Contains(st.Reason, "crashed") {
		t.Fatalf("got %s %q, want fail/crashed", st.Status, st.Reason)
	}
}

func TestRunStepTimeoutKillsProcessGroup(t *testing.T) {
	start := time.Now()
	st := runStep(context.Background(), t.TempDir(), 300*time.Millisecond, helper(t, "hang-with-child"), nil)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("timeout took %s: the grandchild kept the pipe open", d)
	}
	if st.Status != engine.StatusNotChecked || !strings.Contains(st.Reason, "timed out") {
		t.Fatalf("got %s %q, want not_checked/timed out", st.Status, st.Reason)
	}
}

func TestRunStepCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	st := runStep(ctx, t.TempDir(), time.Minute, helper(t, "hang"), nil)
	if st.Status != engine.StatusNotChecked || st.Reason != "cancelled" {
		t.Fatalf("got %s %q, want not_checked/cancelled", st.Status, st.Reason)
	}
}
