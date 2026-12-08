package mcp

import (
	"slices"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

// owaspTop10 is the OWASP Top 10, 2021 edition. Finding tags use the "A03:2021" form.
var owaspTop10 = []struct{ ID, Name string }{
	{"A01:2021", "Broken Access Control"},
	{"A02:2021", "Cryptographic Failures"},
	{"A03:2021", "Injection"},
	{"A04:2021", "Insecure Design"},
	{"A05:2021", "Security Misconfiguration"},
	{"A06:2021", "Vulnerable and Outdated Components"},
	{"A07:2021", "Identification and Authentication Failures"},
	{"A08:2021", "Software and Data Integrity Failures"},
	{"A09:2021", "Security Logging and Monitoring Failures"},
	{"A10:2021", "Server-Side Request Forgery"},
}

// coverage says which checks look for an OWASP item at all. Only these can turn an item into
// "pass"; a finding from any tool can still make an item fail. Keep this conservative: listing a
// tool here claims that its silence means something for that item.
var coverage = map[string][]string{
	"gitleaks":    {"A07:2021"}, // hard-coded credentials
	"osv-scanner": {"A06:2021"}, // known-vulnerable dependencies
	"semgrep":     {"A03:2021"}, // injection rules in p/default
}

// ChecklistItem is one OWASP Top 10 item and its honest status.
type ChecklistItem struct {
	ID        string             `json:"id" jsonschema:"OWASP id, e.g. A03:2021"`
	Name      string             `json:"name"`
	Status    engine.CheckStatus `json:"status" jsonschema:"pass, fail or not_checked; not_checked is not a pass"`
	CheckedBy []string           `json:"checked_by" jsonschema:"checks that cover this item and completed in this scan"`
	Findings  []string           `json:"findings" jsonschema:"ids of findings tagged with this item; pass them to explain_finding"`
	Reason    string             `json:"reason,omitempty" jsonschema:"why the item is not checked"`
}

// Checklist is the security_checklist result.
type Checklist struct {
	Project engine.Project  `json:"project"`
	Edition string          `json:"edition"`
	Note    string          `json:"note"`
	Items   []ChecklistItem `json:"items"`
	Summary engine.Tally    `json:"summary"`
}

const checklistNote = "pass means the checks Shipwise has for this item ran and found nothing; " +
	"they cover part of each item, not all of it. not_checked means no check covered the item in this scan."

// buildChecklist maps a scan report onto the OWASP Top 10.
func buildChecklist(rep report.Report) Checklist {
	ran := map[string]bool{}
	for _, c := range rep.Checks {
		if c.Status == engine.StatusPass || c.Status == engine.StatusFail {
			ran[c.Tool] = true
		}
	}
	cl := Checklist{Project: rep.Project, Edition: "OWASP Top 10 2021", Note: checklistNote}
	for _, item := range owaspTop10 {
		it := ChecklistItem{ID: item.ID, Name: item.Name, CheckedBy: []string{}, Findings: []string{}}
		for _, f := range rep.Findings {
			if slices.ContainsFunc(f.OWASP, func(tag string) bool { return strings.HasPrefix(tag, item.ID) }) {
				it.Findings = append(it.Findings, f.ID)
			}
		}
		for tool, ids := range coverage {
			if ran[tool] && slices.Contains(ids, item.ID) {
				it.CheckedBy = append(it.CheckedBy, tool)
			}
		}
		slices.Sort(it.CheckedBy)
		switch {
		case len(it.Findings) > 0:
			it.Status = engine.StatusFail
			cl.Summary.Fail++
		case len(it.CheckedBy) > 0:
			it.Status = engine.StatusPass
			cl.Summary.Pass++
		default:
			it.Status = engine.StatusNotChecked
			it.Reason = "no check that covers this item completed in this scan"
			cl.Summary.NotChecked++
		}
		cl.Items = append(cl.Items, it)
	}
	return cl
}
