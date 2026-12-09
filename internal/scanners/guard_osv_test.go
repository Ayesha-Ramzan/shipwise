package scanners

import (
	"context"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func TestGuardOSV(t *testing.T) {
	dir := t.TempDir()
	r := fakeRun{stdout: readFixture(t, "osv-lodash.json"), code: 1}
	g := &GuardOSV{osv: &OSV{ensure: okEnsure, run: r.run, db: &fakeDB{}, dbDir: "/cache/osv-db"}}
	res := g.Scan(context.Background(), engine.Project{Root: dir})
	if res.Tool != "guard-osv" || res.Status != engine.StatusFail || len(res.Findings) != 1 {
		t.Fatalf("result = %+v", res)
	}
	f := res.Findings[0]
	if f.RuleID != RuleVulnerableDependency || f.Title == "" || f.Category != engine.CategoryDependency {
		t.Fatalf("finding = %+v", f)
	}

	// No lockfile stays not_checked: Guard must not call a server's dependencies clean.
	nr := fakeRun{code: 128}
	g = &GuardOSV{osv: &OSV{ensure: okEnsure, run: nr.run, db: &fakeDB{}, dbDir: "/cache/osv-db"}}
	if res := g.Scan(context.Background(), engine.Project{Root: dir}); res.Status != engine.StatusNotChecked || res.Tool != "guard-osv" {
		t.Fatalf("no lockfile: %+v", res)
	}
}
