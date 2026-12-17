package crosslayer

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/srcwalk"
)

// Route is one backend route discovered statically: Express, Flask, FastAPI or Next.js.
type Route struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
}

// DiscoverRoutes returns the backend routes found in root's source files and notes about what
// could not be read. It reads source text only, never runs project code, and applies the same
// heuristics as the cross-layer check; routes built at runtime are invisible.
func DiscoverRoutes(ctx context.Context, root string) ([]Route, []string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, err
	}
	walk, err := srcwalk.CollectContext(ctx, root, func(name string) bool {
		return srcwalk.IsSource(name)
	})
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read the project: %w", err)
	}
	notes := append([]string{}, walk.Notes...)
	if err := ctx.Err(); err != nil {
		return nil, notes, err
	}
	var js, py []srcwalk.File
	for _, f := range walk.Files {
		if testPath(f.Rel) {
			continue
		}
		switch srcwalk.Lang(f.Rel) {
		case "js":
			js = append(js, f)
		case "py":
			py = append(py, f)
		}
	}
	found, _ := apiSurface(js, py)
	out := make([]Route, 0, len(found))
	seen := map[Route]bool{}
	for _, r := range found {
		rt := Route{Method: r.method, Path: r.path, File: filepath.ToSlash(r.file), Line: r.line}
		if !seen[rt] {
			seen[rt] = true
			out = append(out, rt)
		}
	}
	slices.SortFunc(out, func(a, b Route) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		if c := strings.Compare(a.Method, b.Method); c != 0 {
			return c
		}
		if c := strings.Compare(a.File, b.File); c != 0 {
			return c
		}
		return a.Line - b.Line
	})
	if len(out) == 0 {
		notes = append(notes, "no backend routes found (Express, Flask, FastAPI or Next.js)")
	}
	return out, notes, nil
}
