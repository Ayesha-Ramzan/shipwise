package engine

import "slices"

// Tally counts checks by outcome. Percent is floor(100 * Pass / Total): not_checked stays in the
// total, so a check that did not run can only lower the score, never raise it. Flooring means one
// failing check can never round up to 100.
type Tally struct {
	Pass       int `json:"pass"`
	Fail       int `json:"fail"`
	NotChecked int `json:"not_checked"`
}

// Total is the number of known checks.
func (t Tally) Total() int { return t.Pass + t.Fail + t.NotChecked }

// Percent is the share of known checks that passed, 0–100. ok is false when there were no checks
// at all: there is no score then, and callers must say so instead of printing 0 or 100.
func (t Tally) Percent() (pct int, ok bool) {
	if t.Total() == 0 {
		return 0, false
	}
	return 100 * t.Pass / t.Total(), true
}

func (t *Tally) add(s CheckStatus) {
	switch s {
	case StatusPass:
		t.Pass++
	case StatusFail:
		t.Fail++
	default:
		t.NotChecked++
	}
}

// Skipped is a check that did not run, with the reason, for the separate "not checked" list.
type Skipped struct {
	Tool   string `json:"tool"`
	Reason string `json:"reason"`
}

// Scorecard is the honest summary of a scan.
type Scorecard struct {
	Overall    Tally              `json:"overall"`
	Categories map[Category]Tally `json:"categories"`
	NotChecked []Skipped          `json:"not_checked"`
}

// Score counts each Result as one check overall. Per category, a result counts once in every area
// it declares (Result.Categories) or has findings in. Within a failed result, an area fails only if
// it has findings there — or if the result failed without any findings, in which case all its areas
// fail. Results with an unknown status count as not checked.
func Score(results []Result) Scorecard {
	sc := Scorecard{Categories: map[Category]Tally{}, NotChecked: []Skipped{}}
	for _, r := range results {
		status := r.Status
		if status != StatusPass && status != StatusFail {
			status = StatusNotChecked
		}
		sc.Overall.add(status)
		if status == StatusNotChecked {
			sc.NotChecked = append(sc.NotChecked, Skipped{Tool: r.Tool, Reason: r.Reason})
		}

		withFindings := map[Category]bool{}
		for _, f := range r.Findings {
			withFindings[f.Category] = true
		}
		areas := slices.Clone(r.Categories)
		for c := range withFindings {
			areas = append(areas, c)
		}
		slices.Sort(areas)
		for _, c := range slices.Compact(areas) {
			s := status
			if status == StatusFail && len(r.Findings) > 0 && !withFindings[c] {
				s = StatusPass
			}
			t := sc.Categories[c]
			t.add(s)
			sc.Categories[c] = t
		}
	}
	return sc
}
