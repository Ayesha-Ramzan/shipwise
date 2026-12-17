package crosslayer

import (
	"path"
	"slices"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"
)

// Next.js declares its API routes by file location, not in code, so they are read from the path
// (and, for the app router, from which HTTP methods the file exports). A route that is not seen
// here makes every frontend call to it a false "no matching backend route".

// Catch-all markers used as a path segment of a route. ":" (one segment) already exists for
// [id]; these two stand for the rest of the path.
const (
	restOne  = ":+" // [...rest]: one or more segments
	restZero = ":*" // [[...rest]]: zero or more segments
)

// nextMethods are the route handler names the app router serves.
var nextMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}

// nextRoutes returns the routes a Next.js file serves: app router `route.*` files (one route per
// exported method) and pages router `pages/api/**` files (any method). Any other file returns nil.
func nextRoutes(rel string, toks []lex.Tok) []route {
	segs := strings.Split(path.Clean(strings.ReplaceAll(rel, "\\", "/")), "/")
	if len(segs) == 0 {
		return nil
	}
	base := segs[len(segs)-1]
	name := strings.TrimSuffix(base, path.Ext(base))
	dirs := segs[:len(segs)-1]

	if i := slices.Index(dirs, "app"); i >= 0 && name == "route" {
		p, ok := nextPath(dirs[i+1:])
		if !ok {
			return nil
		}
		methods := exportedMethods(toks)
		if len(methods) == 0 {
			// Re-exports and wrapped handlers the lexer cannot read: assume any method rather than
			// report a call to a route that exists.
			methods = []string{"ALL"}
		}
		var out []route
		for _, m := range methods {
			out = append(out, route{method: m, path: p, file: rel})
		}
		return out
	}
	for i, d := range dirs {
		if d == "pages" && i+1 < len(dirs) && dirs[i+1] == "api" {
			rest := append(slices.Clone(dirs[i+1:]), name)
			if name == "index" {
				rest = rest[:len(rest)-1]
			}
			p, ok := nextPath(rest)
			if !ok {
				return nil
			}
			return []route{{method: "ALL", path: p, file: rel}}
		}
	}
	return nil
}

// nextPath turns folder (or, for pages, folder and file) names into a URL path. Route groups
// `(name)` and parallel-route slots `@name` do not appear in the URL; `_private` folders are not
// routable at all (ok is false).
func nextPath(segs []string) (string, bool) {
	out := []string{}
	for _, s := range segs {
		switch {
		case s == "":
			continue
		case strings.HasPrefix(s, "_"):
			return "", false
		case strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")"), strings.HasPrefix(s, "@"):
			continue
		case strings.HasPrefix(s, "[[...") && strings.HasSuffix(s, "]]"):
			out = append(out, restZero)
		case strings.HasPrefix(s, "[...") && strings.HasSuffix(s, "]"):
			out = append(out, restOne)
		case strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]"):
			out = append(out, ":")
		default:
			out = append(out, s)
		}
	}
	return "/" + strings.Join(out, "/"), true
}

// exportedMethods lists the HTTP methods a route file exports, in source order, without
// duplicates: `export [async] function GET`, `export const POST = ...`,
// `export { handler as GET, handler as POST }` and `export const { GET, POST } = handlers`.
func exportedMethods(toks []lex.Tok) []string {
	var out []string
	add := func(s string) {
		if nextMethods[s] && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for i := 0; i < len(toks); i++ {
		if !toks[i].IsIdent("export") {
			continue
		}
		j := i + 1
		if j < len(toks) && toks[j].IsIdent("async") {
			j++
		}
		if j >= len(toks) {
			break
		}
		switch {
		case toks[j].IsIdent("function") || toks[j].IsIdent("const") || toks[j].IsIdent("let") || toks[j].IsIdent("var"):
			j++
			if j < len(toks) && toks[j].IsPunct("*") { // generator: not a valid handler, skip the star
				j++
			}
			switch {
			case j < len(toks) && toks[j].Kind == lex.Ident:
				add(toks[j].Text)
			case j < len(toks) && toks[j].IsPunct("{"): // export const { GET, POST } = handlers
				for k := j + 1; k < len(toks) && !toks[k].IsPunct("}"); k++ {
					if toks[k].Kind == lex.Ident {
						add(toks[k].Text)
					}
				}
			}
		case toks[j].IsPunct("{"): // export { a as GET, b }
			for k := j + 1; k < len(toks) && !toks[k].IsPunct("}"); k++ {
				if toks[k].Kind != lex.Ident {
					continue
				}
				// `x as GET` exports under the name after "as"; a plain `GET` exports as itself.
				if k+2 < len(toks) && toks[k+1].IsIdent("as") && toks[k+2].Kind == lex.Ident {
					add(toks[k+2].Text)
					k += 2
					continue
				}
				add(toks[k].Text)
			}
		}
	}
	return out
}
