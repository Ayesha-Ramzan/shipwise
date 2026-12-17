package mcp

import (
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

const (
	// maxScanBytes is a hard upper bound on the JSON document the scan tool returns. A project
	// with thousands of findings must not flood the agent's context; full detail is one
	// explain_finding call away per finding id.
	maxScanBytes = 8 << 10

	// maxRootCauses is how many root-cause groups the summary shows.
	maxRootCauses = 5

	maxTitleBytes    = 140
	maxReasonBytes   = 240
	maxFindingIDByte = 512
	maxNameBytes     = 120
)

const (
	scanSummaryNote = "Summary only: call explain_finding with a finding_id for the full risk, solution, location and code context. " +
		"not_checked is not a pass."
	scanSummaryTruncatedNote = "Summary truncated to fit the response size cap: call explain_finding for a finding id you have, " +
		"or run `shipwise scan --format json` for the complete report. not_checked is not a pass."
)

// RootCause is one line of the scan summary: a group of findings that share a tool and rule.
type RootCause struct {
	Tool      string          `json:"tool"`
	RuleID    string          `json:"rule_id"`
	Severity  string          `json:"severity"`
	Category  engine.Category `json:"category"`
	Count     int             `json:"count"`
	Title     string          `json:"title"`
	FindingID string          `json:"finding_id,omitempty" jsonschema:"the first (worst) finding in this group; pass it to explain_finding"`
}

// Omitted counts what the compact output left out. Omitted counts never change Summary or the
// score: the totals stay complete even when the lists are trimmed.
type Omitted struct {
	RootCauses int `json:"root_causes,omitempty"`
	FindingIDs int `json:"finding_ids,omitempty"`
	NotChecked int `json:"not_checked,omitempty"`
}

// ScanSummary is the compact output of the MCP scan tool. It keeps the score, the counts, the
// top root causes (one line each), the finding ids and the checks that did not run; the full
// finding detail is returned by explain_finding. It is always serialized within maxScanBytes.
type ScanSummary struct {
	SchemaVersion int              `json:"schema_version"`
	Project       engine.Project   `json:"project"`
	Score         report.Score     `json:"score" jsonschema:"known checks passing, never a security level; not_checked stays in the total"`
	Summary       report.Summary   `json:"summary"`
	RootCauses    []RootCause      `json:"root_causes"`
	FindingIDs    []string         `json:"finding_ids"`
	NotChecked    []engine.Skipped `json:"not_checked" jsonschema:"checks that did not run, with the reason; not_checked is not a pass"`
	Truncated     bool             `json:"truncated,omitempty" jsonschema:"true when the size cap removed items from this summary"`
	Omitted       *Omitted         `json:"omitted,omitempty" jsonschema:"how many items the summary left out; totals stay complete"`
	Note          string           `json:"note,omitempty"`
}

// compactScan turns a full report into the summary returned by the scan tool.
func compactScan(rep report.Report) ScanSummary {
	causes, totalCauses := buildRootCauses(rep.Findings)
	s := ScanSummary{
		SchemaVersion: rep.SchemaVersion,
		Project:       rep.Project,
		Score:         rep.Score,
		Summary:       rep.Summary,
		RootCauses:    causes,
		FindingIDs:    []string{},
		NotChecked:    compactSkipped(rep.NotChecked),
		Note:          scanSummaryNote,
	}
	if totalCauses > len(causes) {
		s.Omitted = &Omitted{RootCauses: totalCauses - len(causes)}
	}
	for _, f := range rep.Findings {
		if len(f.ID) <= maxFindingIDByte {
			s.FindingIDs = append(s.FindingIDs, f.ID)
			continue
		}
		// An id too large to carry cannot be passed back to explain_finding; count it instead.
		if s.Omitted == nil {
			s.Omitted = &Omitted{}
		}
		s.Omitted.FindingIDs++
	}
	return fitScanSummary(s)
}

// buildRootCauses groups findings by tool and rule, worst group first (severity, then count),
// and returns at most maxRootCauses groups plus the total number of groups.
func buildRootCauses(findings []report.Finding) ([]RootCause, int) {
	type group struct {
		rc   RootCause
		rank engine.Severity
	}
	var order []string
	byKey := map[string]*group{}
	for _, f := range findings {
		key := f.Tool + "\x00" + f.RuleID
		g, ok := byKey[key]
		if !ok {
			id := f.ID
			if len(id) > maxFindingIDByte {
				id = ""
			}
			g = &group{
				rc: RootCause{
					Tool:      clip(oneLine(f.Tool), maxNameBytes),
					RuleID:    clip(oneLine(f.RuleID), maxNameBytes),
					Severity:  f.Severity,
					Category:  engine.Category(clip(oneLine(string(f.Category)), maxNameBytes)),
					Title:     clip(oneLine(f.Title), maxTitleBytes),
					FindingID: id,
				},
				rank: engine.ParseSeverity(f.Severity),
			}
			byKey[key] = g
			order = append(order, key)
		}
		g.rc.Count++
	}
	groups := make([]*group, 0, len(order))
	for _, k := range order {
		groups = append(groups, byKey[k])
	}
	slices.SortStableFunc(groups, func(a, b *group) int {
		if a.rank != b.rank {
			return int(b.rank) - int(a.rank)
		}
		if a.rc.Count != b.rc.Count {
			return b.rc.Count - a.rc.Count
		}
		if c := strings.Compare(a.rc.Tool, b.rc.Tool); c != 0 {
			return c
		}
		return strings.Compare(a.rc.RuleID, b.rc.RuleID)
	})
	total := len(groups)
	if len(groups) > maxRootCauses {
		groups = groups[:maxRootCauses]
	}
	out := make([]RootCause, len(groups))
	for i, g := range groups {
		out[i] = g.rc
	}
	return out, total
}

func compactSkipped(in []engine.Skipped) []engine.Skipped {
	out := make([]engine.Skipped, 0, len(in))
	for _, sk := range in {
		out = append(out, engine.Skipped{
			Tool:   clip(oneLine(sk.Tool), maxNameBytes),
			Reason: clip(oneLine(sk.Reason), maxReasonBytes),
		})
	}
	return out
}

// fitScanSummary enforces maxScanBytes on the serialized summary. It trims the least important
// lists first (finding ids, then not_checked entries, then root causes) and counts what it
// removed; the totals in Summary and Score are never changed.
func fitScanSummary(s ScanSummary) ScanSummary {
	if s.FindingIDs == nil {
		s.FindingIDs = []string{}
	}
	if s.RootCauses == nil {
		s.RootCauses = []RootCause{}
	}
	if s.NotChecked == nil {
		s.NotChecked = []engine.Skipped{}
	}
	if jsonLen(s) <= maxScanBytes {
		if s.Omitted != nil && *s.Omitted == (Omitted{}) {
			s.Omitted = nil
		}
		return s
	}
	if s.Omitted == nil {
		s.Omitted = &Omitted{}
	} else {
		o := *s.Omitted
		s.Omitted = &o
	}
	s.Truncated = true
	s.Note = scanSummaryTruncatedNote

	// Finding ids first: the root causes above still name a representative id per group.
	ids, dropped := trimPrefix(s.FindingIDs, func(ids []string) int {
		tmp := s
		tmp.FindingIDs = ids
		o := *s.Omitted
		o.FindingIDs += len(s.FindingIDs) - len(ids)
		tmp.Omitted = &o
		return jsonLen(tmp)
	})
	s.Omitted.FindingIDs += dropped
	s.FindingIDs = ids
	if jsonLen(s) <= maxScanBytes {
		return s
	}

	// Then not_checked entries (Summary.NotChecked and the overall tally still count them).
	skipped, dropped := trimPrefix(s.NotChecked, func(skipped []engine.Skipped) int {
		tmp := s
		tmp.NotChecked = skipped
		o := *s.Omitted
		o.NotChecked += len(s.NotChecked) - len(skipped)
		tmp.Omitted = &o
		return jsonLen(tmp)
	})
	s.Omitted.NotChecked += dropped
	s.NotChecked = skipped
	if jsonLen(s) <= maxScanBytes {
		return s
	}

	// Then root causes.
	causes, dropped := trimPrefix(s.RootCauses, func(causes []RootCause) int {
		tmp := s
		tmp.RootCauses = causes
		o := *s.Omitted
		o.RootCauses += len(s.RootCauses) - len(causes)
		tmp.Omitted = &o
		return jsonLen(tmp)
	})
	s.Omitted.RootCauses += dropped
	s.RootCauses = causes
	if jsonLen(s) <= maxScanBytes {
		return s
	}

	// Last resort: keep only the fixed-size fields (bounded by the engine's category set), so
	// the hard cap holds even if a project path or tool string was huge.
	o := *s.Omitted
	o.RootCauses += len(s.RootCauses)
	o.FindingIDs += len(s.FindingIDs)
	o.NotChecked += len(s.NotChecked)
	return ScanSummary{
		SchemaVersion: s.SchemaVersion,
		Score:         report.Score{Label: clip(oneLine(s.Score.Label), maxNameBytes), Overall: s.Score.Overall},
		Summary:       s.Summary,
		RootCauses:    []RootCause{},
		FindingIDs:    []string{},
		NotChecked:    []engine.Skipped{},
		Truncated:     true,
		Omitted:       &o,
		Note:          scanSummaryTruncatedNote,
	}
}

// trimPrefix returns the longest prefix of items for which size reports at most maxScanBytes.
func trimPrefix[T any](items []T, size func([]T) int) ([]T, int) {
	n := len(items)
	lo, hi := 0, n
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		if size(items[:mid]) <= maxScanBytes {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return items[:lo], n - lo
}

func jsonLen(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return maxScanBytes + 1
	}
	return len(b)
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// clip truncates s to at most maxBytes bytes without splitting a UTF-8 rune.
func clip(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "…"
	if maxBytes <= len(ellipsis) {
		return ellipsis
	}
	cut := maxBytes - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + ellipsis
}
