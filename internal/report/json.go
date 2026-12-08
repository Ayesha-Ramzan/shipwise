package report

import (
	"encoding/json"
	"io"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// JSON writes the report as one indented JSON document (schema in kb/modules/report.md).
func JSON(w io.Writer, p engine.Project, results []engine.Result, card engine.Scorecard, opts Options) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	// Titles and code snippets often contain < > &; escaping them would make the file harder to read
	// and gives no protection, since the JSON is never embedded in HTML.
	enc.SetEscapeHTML(false)
	return enc.Encode(Build(p, results, card, opts))
}
