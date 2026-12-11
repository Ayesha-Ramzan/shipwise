package report

import "github.com/Ayesha-Ramzan/shipwise/internal/engine"

// GuardServer summarizes the checks that apply to a single configured server.
type GuardServer struct {
	Name       string           `json:"name"`
	Config     string           `json:"config"`
	Grade      string           `json:"grade,omitempty"`
	Score      Tally            `json:"score"`
	NotChecked []engine.Skipped `json:"not_checked"`
}

func GradeGuardServer(name, config string, results []engine.Result) GuardServer {
	card := engine.Score(results)
	server := GuardServer{Name: name, Config: config, Score: tally(card.Overall), NotChecked: card.NotChecked}
	score, ok := card.Overall.Percent()
	if !ok {
		return server
	}
	// A starts at 90, B at 80, C at 70, D at 60 and E at 50. Skipped checks reduce
	// the score. High and critical findings cap the grade at D and F, respectively.
	index := min(5, max(0, (99-score)/10))
	for _, r := range results {
		for _, f := range r.Findings {
			switch f.Severity {
			case engine.SeverityCritical:
				index = 5
			case engine.SeverityHigh:
				index = max(index, 3)
			}
		}
	}
	server.Grade = string("ABCDEF"[index])
	return server
}
