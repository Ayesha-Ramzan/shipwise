package engine

import (
	"context"
	"strings"
	"testing"
	"time"
)

// fake is a configurable Scanner for tests.
type fake struct {
	name    string
	applies bool
	scan    func(ctx context.Context) Result
	panicIn string // "applies" or "scan"
}

func (f fake) Name() string { return f.name }
func (f fake) Applies(Project) bool {
	if f.panicIn == "applies" {
		panic("boom in applies")
	}
	return f.applies
}
func (f fake) Scan(ctx context.Context, _ Project) Result {
	if f.panicIn == "scan" {
		panic("boom in scan")
	}
	return f.scan(ctx)
}

func returns(r Result) func(context.Context) Result {
	return func(context.Context) Result { return r }
}

func TestRunWithTimeout(t *testing.T) {
	high := Finding{RuleID: "r", Severity: SeverityHigh, Category: CategorySecurity}
	blockUntilDone := func(ctx context.Context) Result { <-ctx.Done(); return Result{Status: StatusPass} }
	ignoresCtx := func(context.Context) Result { time.Sleep(time.Second); return Result{Status: StatusPass} }

	cases := []struct {
		name       string
		s          fake
		wantNone   bool
		wantStatus CheckStatus
		wantReason string
	}{
		{"pass", fake{name: "a", applies: true, scan: returns(Result{Status: StatusPass})}, false, StatusPass, ""},
		{"not applicable", fake{name: "a", scan: returns(Result{Status: StatusPass})}, true, "", ""},
		{"panic in scan", fake{name: "a", applies: true, panicIn: "scan"}, false, StatusNotChecked, "crashed: boom in scan"},
		{"panic in applies", fake{name: "a", panicIn: "applies"}, false, StatusNotChecked, "crashed: boom in applies"},
		{"timeout honoring ctx", fake{name: "a", applies: true, scan: blockUntilDone}, false, StatusNotChecked, "timed out"},
		{"timeout ignoring ctx", fake{name: "a", applies: true, scan: ignoresCtx}, false, StatusNotChecked, "timed out"},
		{"pass with findings is fail", fake{name: "a", applies: true, scan: returns(Result{Status: StatusPass, Findings: []Finding{high}})}, false, StatusFail, ""},
		{"empty status", fake{name: "a", applies: true, scan: returns(Result{})}, false, StatusNotChecked, "unknown status"},
		{"not checked without reason", fake{name: "a", applies: true, scan: returns(Result{Status: StatusNotChecked})}, false, StatusNotChecked, "no reason"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			start := time.Now()
			got := RunWithTimeout(context.Background(), Project{}, []Scanner{c.s}, 50*time.Millisecond)
			if time.Since(start) > 500*time.Millisecond {
				t.Fatalf("runner waited %s; a stuck scanner must not hold the scan", time.Since(start))
			}
			if c.wantNone {
				if len(got) != 0 {
					t.Fatalf("got %v, want no result", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("got %d results, want 1", len(got))
			}
			r := got[0]
			if r.Tool != "a" || r.Status != c.wantStatus || !strings.Contains(r.Reason, c.wantReason) {
				t.Fatalf("got %+v, want tool a, status %s, reason containing %q", r, c.wantStatus, c.wantReason)
			}
		})
	}
}

func TestRunConcurrentAndOrdered(t *testing.T) {
	slow := func(context.Context) Result { time.Sleep(100 * time.Millisecond); return Result{Status: StatusPass} }
	var scanners []Scanner
	for _, n := range []string{"a", "b", "c", "d"} {
		scanners = append(scanners, fake{name: n, applies: true, scan: slow})
	}
	start := time.Now()
	got := Run(context.Background(), Project{}, scanners)
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Fatalf("4 × 100ms scanners took %s; they must run concurrently", d)
	}
	for i, n := range []string{"a", "b", "c", "d"} {
		if got[i].Tool != n {
			t.Fatalf("result %d is %q, want %q (scanner order)", i, got[i].Tool, n)
		}
	}
}

func TestRunCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	block := func(ctx context.Context) Result { <-ctx.Done(); return Result{Status: StatusPass} }
	got := Run(ctx, Project{}, []Scanner{fake{name: "a", applies: true, scan: block}})
	if got[0].Status != StatusNotChecked {
		t.Fatalf("cancelled scan reported %s, want not_checked", got[0].Status)
	}
}

func TestRegister(t *testing.T) {
	saved := registry
	t.Cleanup(func() { registry = saved })
	registry = nil

	Register(fake{name: "x"})
	if got := Registered(); len(got) != 1 || got[0].Name() != "x" {
		t.Fatalf("Registered() = %v", got)
	}
	for _, s := range []Scanner{fake{name: "x"}, fake{name: ""}, nil} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Register(%v) did not panic", s)
				}
			}()
			Register(s)
		}()
	}
}
