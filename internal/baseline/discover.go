// Package baseline finds the routes and pages a project has, builds the prompt for the user's
// coding agent to write baseline smoke tests, and validates what the agent may change. It reads
// source text only and never runs project code.
package baseline

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/crosslayer"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/srcwalk"
)

// Page is one frontend page discovered from the file layout (Next.js app or pages router).
type Page struct {
	Path string `json:"path"`
	File string `json:"file"`
}

// Discovery is everything static discovery found for baseline smoke tests.
type Discovery struct {
	Routes []crosslayer.Route `json:"routes"`
	Pages  []Page             `json:"pages"`
	Notes  []string           `json:"notes,omitempty"`
}

// Discover finds backend routes (Express, Flask, FastAPI, Next.js) and frontend pages (Next.js
// app/pages router) under root. The lists are sorted and never nil.
func Discover(ctx context.Context, root string) (Discovery, error) {
	routes, routeNotes, err := crosslayer.DiscoverRoutes(ctx, root)
	if err != nil {
		return Discovery{}, err
	}
	pages, pageNotes, err := discoverPages(ctx, root)
	if err != nil {
		return Discovery{}, err
	}
	if routes == nil {
		routes = []crosslayer.Route{}
	}
	if pages == nil {
		pages = []Page{}
	}
	d := Discovery{Routes: routes, Pages: pages}
	d.Notes = append(d.Notes, routeNotes...)
	d.Notes = append(d.Notes, pageNotes...)
	return d, nil
}

func discoverPages(ctx context.Context, root string) ([]Page, []string, error) {
	walk, err := srcwalk.CollectContext(ctx, root, func(name string) bool {
		switch strings.ToLower(filepath.Ext(name)) {
		case ".js", ".jsx", ".ts", ".tsx", ".mdx":
			return true
		}
		return false
	})
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read the project: %w", err)
	}
	notes := append([]string{}, walk.Notes...)
	if err := ctx.Err(); err != nil {
		return nil, notes, err
	}
	seen := map[Page]bool{}
	pages := []Page{}
	for _, f := range walk.Files {
		rel := filepath.ToSlash(f.Rel)
		if IsTestFile(rel) {
			continue
		}
		if p, ok := nextPage(rel); ok {
			page := Page{Path: p, File: rel}
			if !seen[page] {
				seen[page] = true
				pages = append(pages, page)
			}
		}
	}
	slices.SortFunc(pages, func(a, b Page) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.File, b.File)
	})
	if len(pages) == 0 {
		notes = append(notes, "no frontend pages found (Next.js app/pages router)")
	}
	return pages, notes, nil
}

// nextPage maps a Next.js page file to its URL path. App router files must be named page.*;
// pages router files live under pages/ (except pages/api, _app, _document, _error and 404/500).
func nextPage(rel string) (string, bool) {
	clean := path.Clean(strings.ReplaceAll(rel, "\\", "/"))
	segs := strings.Split(clean, "/")
	if len(segs) == 0 {
		return "", false
	}
	base := segs[len(segs)-1]
	ext := strings.ToLower(path.Ext(base))
	switch ext {
	case ".js", ".jsx", ".ts", ".tsx", ".mdx":
	default:
		return "", false
	}
	name := strings.TrimSuffix(base, path.Ext(base))
	dirs := segs[:len(segs)-1]

	// The first app/ or pages/ folder decides the router (so pages/app/page.jsx is a pages-router
	// page /app, and app/pages/page.jsx is an app-router page /pages).
	for i, d := range dirs {
		switch d {
		case "app":
			if name != "page" {
				return "", false
			}
			return pagePath(dirs[i+1:])
		case "pages":
			if i+1 >= len(segs) {
				return "", false
			}
			rest := append([]string{}, segs[i+1:]...)
			if rest[0] == "api" {
				return "", false
			}
			if strings.HasPrefix(name, "_") || name == "404" || name == "500" {
				return "", false
			}
			if name == "index" {
				rest = rest[:len(rest)-1]
			} else {
				rest[len(rest)-1] = name
			}
			return pagePath(rest)
		}
	}
	return "", false
}

// pagePath turns folder/file names into a URL path: route groups (name) and parallel slots
// @name disappear; _private segments make the page non-routable; [id], [...rest] and [[...rest]]
// become :, :+ and :*.
func pagePath(segs []string) (string, bool) {
	out := make([]string, 0, len(segs))
	for _, s := range segs {
		switch {
		case s == "" || s == ".":
			continue
		case strings.HasPrefix(s, "_"):
			return "", false
		case strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")"), strings.HasPrefix(s, "@"):
			continue
		case strings.HasPrefix(s, "[[...") && strings.HasSuffix(s, "]]"):
			out = append(out, ":*")
		case strings.HasPrefix(s, "[...") && strings.HasSuffix(s, "]"):
			out = append(out, ":+")
		case strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]"):
			out = append(out, ":")
		default:
			out = append(out, s)
		}
	}
	return "/" + strings.Join(out, "/"), true
}

// IsTestFile reports whether rel is a test file Shipwise may keep from baseline generation:
// Go *_test.go, Python test_*.py / *_test.py, JS/TS *.test.* / *.spec.* / *.cy.*, or source files
// inside a test/tests/__tests__/spec/specs directory.
func IsTestFile(rel string) bool {
	rel = strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(rel), "\\", "/"), "./")
	base := strings.ToLower(path.Base(rel))
	if strings.HasSuffix(base, "_test.go") {
		return true
	}
	ext := strings.ToLower(path.Ext(base))
	if ext == ".py" && (strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py")) {
		return true
	}
	switch ext {
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts":
		if strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || strings.Contains(base, ".cy.") {
			return true
		}
		return inTestDir(rel)
	case ".py", ".go":
		return inTestDir(rel)
	}
	return false
}

func inTestDir(rel string) bool {
	for _, part := range strings.Split(path.Dir(rel), "/") {
		switch strings.ToLower(part) {
		case "test", "tests", "__tests__", "spec", "specs":
			return true
		}
	}
	return false
}
