package scanners

import (
	"context"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// RuleVulnerableDependency is the Guard rule ID of a known-vulnerable dependency of an MCP server.
const RuleVulnerableDependency = "guard/supply-vulnerable-dependency"

// GuardOSV is the OSV wrapper (offline databases, one finding per vulnerable package) run on an
// MCP server's folder for `shipwise guard` (check 4). Findings keep the package and its advisories
// in the title and ID; only the rule ID changes, so Guard reports one rule family. A folder
// without a lockfile stays not_checked, as in `shipwise scan`.
type GuardOSV struct{ osv *OSV }

// NewGuardOSV returns the Guard dependency check. Not registered for `shipwise scan`.
func NewGuardOSV() *GuardOSV { return &GuardOSV{osv: NewOSV()} }

func (g *GuardOSV) Name() string { return "guard-osv" }

func (g *GuardOSV) Applies(engine.Project) bool { return true }

func (g *GuardOSV) Scan(ctx context.Context, p engine.Project) engine.Result {
	res := g.osv.Scan(ctx, p)
	res.Tool = g.Name()
	for i := range res.Findings {
		res.Findings[i].RuleID = RuleVulnerableDependency
	}
	return res
}
