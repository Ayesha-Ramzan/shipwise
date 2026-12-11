package fixproof

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Mode chooses how much of the test suite runs.
type Mode int

const (
	// ModeDefault runs the tests related to the changed files, and the full suite when none can be
	// selected.
	ModeDefault Mode = iota
	// ModeQuick runs related tests only; with none related, tests are not_checked (so the fix is
	// not kept: decision #22.4).
	ModeQuick
	// ModeDeep always runs the full suite.
	ModeDeep
)

// DefaultCommandTimeout bounds one build or test command.
const DefaultCommandTimeout = 10 * time.Minute

// Options tune VerifyWith. The zero value is Verify's behavior.
type Options struct {
	Scanners    []engine.Scanner // nil = engine.Registered()
	Mode        Mode
	Timeout     time.Duration // per build/test command; 0 = DefaultCommandTimeout
	ScanTimeout time.Duration // per scanner; 0 = engine.DefaultTimeout
	// Targets are finding IDs (from the baseline) the change is meant to fix. Each must be fixed,
	// verified by a re-run of its tool, for the outcome to be proven.
	Targets []string
}

// Step is one build or test command and its honest outcome.
type Step struct {
	Name      string             `json:"name"` // e.g. "tests (go)"
	Command   []string           `json:"command,omitempty"`
	Status    engine.CheckStatus `json:"status"`
	Reason    string             `json:"reason,omitempty"`
	Output    string             `json:"output,omitempty"` // tail of stdout+stderr
	Duration  time.Duration      `json:"duration_ns"`
	Selection string             `json:"selection,omitempty"` // tests: "related" or "full"
	Passed    int                `json:"passed"`              // tests: -1 when the runner's output gave no count
	Failed    int                `json:"failed"`
}

// ScanCheck is the re-scan after the change.
type ScanCheck struct {
	Status  engine.CheckStatus `json:"status"`
	Reason  string             `json:"reason,omitempty"`
	Results []engine.Result    `json:"results"`
}

// Outcome is everything Verify learned. Proven is the only thing that may keep a change.
type Outcome struct {
	Builds     []Step           `json:"builds"`
	Tests      []Step           `json:"tests"`
	Scan       ScanCheck        `json:"scan"`
	Fixed      []engine.Finding `json:"fixed"`      // baseline findings gone, confirmed by their tool
	Introduced []engine.Finding `json:"introduced"` // new findings in the changed files
	Unverified []engine.Finding `json:"unverified"` // baseline findings whose tool did not run again
	Proven     bool             `json:"proven"`
	Reasons    []string         `json:"reasons,omitempty"` // why not proven
}

// Verify runs the project's build and tests and a re-scan after a change to changedFiles
// (slash-separated, relative to p.Root), comparing against the baseline findings from before it.
func Verify(ctx context.Context, p engine.Project, changedFiles []string, baseline []engine.Finding) Outcome {
	return VerifyWith(ctx, p, changedFiles, baseline, Options{})
}

// VerifyWith is Verify with options. A change is Proven only when no build fails, at least one
// test suite ran and passed, the re-scan ran and found nothing new in the changed files, every
// baseline finding there was re-checked by its own tool, and every target is fixed.
func VerifyWith(ctx context.Context, p engine.Project, changedFiles []string, baseline []engine.Finding, opts Options) Outcome {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultCommandTimeout
	}
	if opts.ScanTimeout <= 0 {
		opts.ScanTimeout = engine.DefaultTimeout
	}
	if opts.Scanners == nil {
		opts.Scanners = engine.Registered()
	}
	var o Outcome
	for _, s := range detectSuites(p.Root) {
		if b := s.build(changedFiles); b != nil {
			o.Builds = append(o.Builds, runStep(ctx, p.Root, opts.Timeout, *b, nil))
		}
		o.Tests = append(o.Tests, runTests(ctx, p.Root, opts, s, changedFiles))
	}
	if ctx.Err() == nil {
		o.Scan.Results = engine.RunWithTimeout(ctx, p, opts.Scanners, opts.ScanTimeout)
	}
	compareScan(&o, changedFiles, baseline)
	judge(&o, ctx, baseline, opts.Targets)
	return o
}

// runTests picks related or full tests per mode and falls back to the full suite in the default
// mode when related selection is impossible or ran nothing.
func runTests(ctx context.Context, root string, opts Options, s suite, changed []string) Step {
	full := s.full()
	if full.reason != "" {
		return Step{Name: full.name, Status: engine.StatusNotChecked, Reason: full.reason, Passed: -1, Failed: -1}
	}
	if opts.Mode != ModeDeep {
		if rel := s.related(changed); rel != nil {
			st := runStep(ctx, root, opts.Timeout, *rel, rel.count)
			st.Selection = "related"
			// Fall back only when selection ran nothing. A timeout or a missing runner would just
			// repeat on the full suite and double the wait.
			if st.Reason != reasonNoTests || opts.Mode == ModeQuick {
				return st
			}
		} else if opts.Mode == ModeQuick {
			return Step{Name: full.name, Status: engine.StatusNotChecked, Selection: "related", Passed: -1, Failed: -1,
				Reason: "no tests related to the changed files (--quick never runs the full suite)"}
		}
	}
	st := runStep(ctx, root, opts.Timeout, full, full.count)
	st.Selection = "full"
	return st
}

// reasonNoTests marks a run that selected zero tests; only then does selection fall back.
const reasonNoTests = "no tests ran"

// RunTestSuites runs the full suite for each ecosystem detected at root.
func RunTestSuites(ctx context.Context, root string, timeout time.Duration) []Step {
	if timeout <= 0 {
		timeout = DefaultCommandTimeout
	}
	opts := Options{Mode: ModeDeep, Timeout: timeout}
	var steps []Step
	for _, s := range detectSuites(root) {
		steps = append(steps, runTests(ctx, root, opts, s, nil))
	}
	return steps
}

// countFunc extracts passed/failed test counts from output; -1 means unknown.
type countFunc func(out string) (passed, failed int)

func runStep(ctx context.Context, root string, timeout time.Duration, c command, count countFunc) Step {
	st := Step{Name: c.name, Command: c.argv, Passed: -1, Failed: -1}
	if c.reason != "" {
		st.Status, st.Reason = engine.StatusNotChecked, c.reason
		return st
	}
	if err := ctx.Err(); err != nil {
		st.Status, st.Reason = engine.StatusNotChecked, "cancelled before it ran"
		return st
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r := runArgv(cctx, root, []string{"CI=1", "NO_COLOR=1", "FORCE_COLOR=0"}, c.argv...)
	shown := r.Output
	if c.display != nil {
		shown = c.display(r.Output)
	}
	st.Duration, st.Output = r.Duration, tail(shown, 4000)
	if count != nil {
		st.Passed, st.Failed = count(string(r.Output))
	}
	switch {
	case errors.Is(r.Ctx, context.DeadlineExceeded) && ctx.Err() == nil:
		st.Status, st.Reason = engine.StatusNotChecked, fmt.Sprintf("timed out after %s", timeout)
	case r.Ctx != nil:
		st.Status, st.Reason = engine.StatusNotChecked, "cancelled"
	case errors.Is(r.Err, exec.ErrNotFound):
		st.Status, st.Reason = engine.StatusNotChecked, fmt.Sprintf("%s not found on PATH", c.argv[0])
	case r.Err != nil:
		st.Status, st.Reason = engine.StatusFail, fmt.Sprintf("crashed: %v", r.Err)
	case c.notChecked != nil && c.notChecked(r.Exit, string(r.Output)) != "":
		st.Status, st.Reason = engine.StatusNotChecked, c.notChecked(r.Exit, string(r.Output))
	case r.Exit != 0:
		st.Status, st.Reason = engine.StatusFail, fmt.Sprintf("exit code %d", r.Exit)
	case count != nil && st.Passed == 0 && st.Failed <= 0:
		st.Status, st.Reason = engine.StatusNotChecked, reasonNoTests
	case st.Failed > 0:
		// Exit 0 with failures reported happens with misconfigured scripts; trust the failures.
		st.Status, st.Reason = engine.StatusFail, fmt.Sprintf("%d tests failed", st.Failed)
	default:
		st.Status = engine.StatusPass
	}
	return st
}

// group identifies "the same problem" across a code change. Lines shift when code is edited, so
// Key() (which includes the line) would report a moved finding as fixed plus new.
type group struct{ tool, rule, file string }

func groupOf(f engine.Finding) group { return group{f.Tool, f.RuleID, f.Location.File} }

func compareScan(o *Outcome, changed []string, baseline []engine.Finding) {
	inChanged := map[string]bool{}
	for _, c := range changed {
		inChanged[c] = true
	}
	ran := map[string]bool{}
	for _, r := range o.Scan.Results {
		if r.Status == engine.StatusPass || r.Status == engine.StatusFail {
			ran[r.Tool] = true
		}
	}

	before := map[group][]engine.Finding{}
	for _, f := range baseline {
		if inChanged[f.Location.File] {
			before[groupOf(f)] = append(before[groupOf(f)], f)
		}
	}
	after := map[group][]engine.Finding{}
	for _, r := range o.Scan.Results {
		for _, f := range r.Findings {
			if inChanged[f.Location.File] {
				after[groupOf(f)] = append(after[groupOf(f)], f)
			}
		}
	}

	keys := slices.Collect(func(yield func(group) bool) {
		for g := range before {
			if !yield(g) {
				return
			}
		}
		for g := range after {
			if _, dup := before[g]; !dup && !yield(g) {
				return
			}
		}
	})
	slices.SortFunc(keys, func(a, b group) int {
		return strings.Compare(a.tool+"\x00"+a.file+"\x00"+a.rule, b.tool+"\x00"+b.file+"\x00"+b.rule)
	})
	for _, g := range keys {
		b, a := before[g], after[g]
		if !ran[g.tool] {
			// Its tool did not run again: absence proves nothing.
			o.Unverified = append(o.Unverified, b...)
			continue
		}
		if len(b) > len(a) {
			o.Fixed = append(o.Fixed, b[len(a):]...)
		}
		if len(a) > len(b) {
			o.Introduced = append(o.Introduced, a[len(b):]...)
		}
	}

	switch {
	case len(ran) == 0:
		o.Scan.Status, o.Scan.Reason = engine.StatusNotChecked, "no scanner ran"
	case len(o.Introduced) > 0:
		o.Scan.Status, o.Scan.Reason = engine.StatusFail, fmt.Sprintf("%d new findings in the changed files", len(o.Introduced))
	case len(o.Unverified) > 0:
		o.Scan.Status, o.Scan.Reason = engine.StatusNotChecked, fmt.Sprintf("%d earlier findings could not be re-checked (their scanner did not run)", len(o.Unverified))
	default:
		o.Scan.Status = engine.StatusPass
	}
}

func judge(o *Outcome, ctx context.Context, baseline []engine.Finding, targets []string) {
	var why []string
	// A build step exists only when the project has one, so anything short of pass (a timeout, a
	// missing toolchain) means the change was never built.
	for _, b := range o.Builds {
		switch b.Status {
		case engine.StatusPass:
		case engine.StatusFail:
			why = append(why, fmt.Sprintf("%s failed: %s", b.Name, b.Reason))
		default:
			why = append(why, fmt.Sprintf("%s not checked: %s", b.Name, b.Reason))
		}
	}
	testsPassed := 0
	for _, t := range o.Tests {
		switch t.Status {
		case engine.StatusPass:
			testsPassed++
		case engine.StatusFail:
			why = append(why, fmt.Sprintf("%s failed: %s", t.Name, t.Reason))
		default:
			why = append(why, fmt.Sprintf("%s not checked: %s", t.Name, t.Reason))
		}
	}
	if len(o.Tests) == 0 {
		why = append(why, "no test suite found: the fix cannot be proven")
	} else if testsPassed == 0 && len(why) == 0 {
		why = append(why, "no tests passed")
	}
	if o.Scan.Status != engine.StatusPass {
		why = append(why, "re-scan "+string(o.Scan.Status)+": "+o.Scan.Reason)
	}
	// Within a group, which copy counts as "fixed" is arbitrary, so a target is fixed when its
	// group shrank.
	fixed := map[group]bool{}
	for _, f := range o.Fixed {
		fixed[groupOf(f)] = true
	}
	for _, id := range targets {
		i := slices.IndexFunc(baseline, func(f engine.Finding) bool { return f.ID == id })
		switch {
		case i < 0:
			why = append(why, fmt.Sprintf("target finding %s is not in the baseline scan", id))
		case !fixed[groupOf(baseline[i])]:
			why = append(why, fmt.Sprintf("target finding %s is not fixed", id))
		}
	}
	if ctx.Err() != nil {
		why = append(why, "verification was interrupted")
	}
	o.Reasons = why
	o.Proven = len(why) == 0
}
