package engine

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// DefaultTimeout bounds one scanner run. Large repos make Semgrep slow, so it is generous.
const DefaultTimeout = 10 * time.Minute

// Run runs every applicable scanner concurrently with DefaultTimeout each.
func Run(ctx context.Context, p Project, scanners []Scanner) []Result {
	return RunWithTimeout(ctx, p, scanners, DefaultTimeout)
}

// RunWithTimeout runs every applicable scanner concurrently, each under its own deadline. Results
// keep the scanners' order; scanners that do not apply produce no result. A scanner that panics,
// times out, or returns no honest status becomes StatusNotChecked with a reason — it can never
// make the project look cleaner than it is.
func RunWithTimeout(ctx context.Context, p Project, scanners []Scanner, timeout time.Duration) []Result {
	slots := make([]*Result, len(scanners))
	var wg sync.WaitGroup
	jobs := make(chan int, len(scanners))
	for i := range scanners {
		jobs <- i
	}
	close(jobs)
	for range min(ScanOptionsFrom(ctx).Jobs, len(scanners)) {
		wg.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					r := notChecked(safeName(scanners[i]), "scan cancelled")
					slots[i] = &r
					continue
				}
				slots[i] = runOne(ctx, p, scanners[i], timeout)
			}
		})
	}
	wg.Wait()

	results := make([]Result, 0, len(scanners))
	for _, r := range slots {
		if r != nil {
			results = append(results, *r)
		}
	}
	if p.DetectionNote != "" {
		results = append(results, notChecked("stack detection", p.DetectionNote))
	}
	return results
}

// runOne returns nil when the scanner does not apply.
func runOne(ctx context.Context, p Project, s Scanner, timeout time.Duration) *Result {
	name := safeName(s)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type outcome struct {
		res     Result
		applies bool
	}
	// Buffered so a scanner that ignores ctx and returns late does not block forever on send; its
	// goroutine still lives until Scan returns, which is the scanner's bug to fix, not a hang here.
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if v := recover(); v != nil {
				done <- outcome{res: notChecked(name, fmt.Sprintf("scanner crashed: %v", v)), applies: true}
			}
		}()
		if !s.Applies(p) {
			done <- outcome{}
			return
		}
		done <- outcome{res: s.Scan(ctx, p), applies: true}
	}()

	select {
	case o := <-done:
		if !o.applies {
			return nil
		}
		r := normalize(name, o.res)
		return &r
	case <-ctx.Done():
		reason := fmt.Sprintf("timed out after %s", timeout)
		if ctx.Err() == context.Canceled {
			reason = "scan cancelled"
		}
		r := notChecked(name, reason)
		return &r
	}
}

func safeName(s Scanner) (name string) {
	defer func() {
		if recover() != nil {
			name = "unknown-scanner"
		}
	}()
	return s.Name()
}

func notChecked(tool, reason string) Result {
	return Result{Tool: tool, Status: StatusNotChecked, Reason: reason}
}

// normalize enforces the honesty rules on whatever a scanner returned.
func normalize(name string, r Result) Result {
	if r.Tool == "" {
		r.Tool = name
	}
	switch r.Status {
	case StatusPass:
		if len(r.Findings) > 0 {
			// A check that reports problems cannot pass.
			r.Status = StatusFail
		}
	case StatusFail:
	case StatusNotChecked:
		if r.Reason == "" {
			r.Reason = "scanner gave no reason"
		}
		// Findings from a run that did not complete are kept: hiding them would be worse.
	default:
		r.Reason = fmt.Sprintf("scanner returned unknown status %q", r.Status)
		r.Status = StatusNotChecked
	}
	return r
}
