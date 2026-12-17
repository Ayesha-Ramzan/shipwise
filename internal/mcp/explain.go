package mcp

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

// excerptContext is how many lines are shown before and after the finding's line.
const excerptContext = 5

// maxLineBytes caps one excerpt line, so a minified bundle cannot flood the agent's context.
const maxLineBytes = 400

// Line is one numbered source line.
type Line struct {
	Number int    `json:"number"`
	Text   string `json:"text"`
}

// Explanation is the explain_finding result.
type Explanation struct {
	Finding     report.Finding `json:"finding"`
	Excerpt     []Line         `json:"excerpt" jsonschema:"source lines around the finding; empty when unavailable (see excerpt_note)"`
	ExcerptNote string         `json:"excerpt_note,omitempty"`
}

// MatchingFindings looks up an exact finding ID before optionally matching rule IDs.
func MatchingFindings(rep report.Report, id string, matchRule bool) []report.Finding {
	var matches []report.Finding
	for _, f := range rep.Findings {
		if f.ID == id {
			return []report.Finding{f}
		}
		if matchRule && f.RuleID == id {
			matches = append(matches, f)
		}
	}
	return matches
}

func explainFinding(root string, f report.Finding, findings []report.Finding) Explanation {
	ex := Explanation{Finding: f, Excerpt: []Line{}}
	for _, known := range findings {
		if known.Category == engine.CategorySecret && filepath.Clean(known.Location.File) == filepath.Clean(f.Location.File) {
			ex.ExcerptNote = "source excerpt withheld for a file with a secret finding"
			return ex
		}
	}
	if f.Location.Line <= 0 {
		ex.ExcerptNote = "the finding has no line number (it is about the whole file)"
		return ex
	}
	lines, note := excerpt(root, f.Location.File, f.Location.Line)
	ex.Excerpt, ex.ExcerptNote = lines, note
	return ex
}

// excerpt reads the lines around line in file. The file comes from a scanner, not from the client,
// but it is still confined to the project: a symlink or "../" in a finding must not make this tool
// read anything outside it.
func excerpt(root, file string, line int) ([]Line, string) {
	name := filepath.FromSlash(file)
	if filepath.IsAbs(name) {
		var err error
		name, err = filepath.Rel(root, name)
		if err != nil {
			return []Line{}, "the file is not readable inside the project"
		}
	}
	work, err := os.OpenRoot(root)
	if err != nil {
		return []Line{}, "the project directory could not be opened"
	}
	defer work.Close()
	info, err := work.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return []Line{}, "the file is not readable inside the project"
	}
	f, err := work.Open(name)
	if err != nil {
		return []Line{}, "the file is not readable inside the project"
	}
	defer f.Close()

	out := []Line{}
	first, last := max(1, line-excerptContext), line+excerptContext
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for n := 1; n <= last && sc.Scan(); n++ {
		if n < first {
			continue
		}
		text := sc.Text()
		if len(text) > maxLineBytes {
			text = strings.ToValidUTF8(text[:maxLineBytes], "") + " …" // the cut may split a rune
		}
		out = append(out, Line{Number: n, Text: text})
	}
	if sc.Err() != nil {
		return []Line{}, "the file could not be read as text"
	}
	if len(out) == 0 {
		return out, "the file is shorter than the finding's line; it may have changed since the scan"
	}
	return out, ""
}
