// Package crosslayer holds the built-in cross-layer checks of `shipwise scan`: it compares what
// one layer says with what another implements, instead of checking each file alone.
//
//   - Frontend API calls (fetch, axios, $.ajax, XMLHttpRequest) against backend routes
//     (Express, Flask, FastAPI): a call with no route is a broken contract.
//   - Browser-side validation (zod/yup/joi schemas, HTML form constraints) against the backend
//     handler that receives the body: validation that exists only in the browser is not a
//     security boundary.
//   - SQL tables used in source code against the tables the schema defines: a query on a table
//     nobody created fails at runtime.
//
// It reads source text only (never runs project code) and is a heuristic: routes or tables built
// at runtime are invisible, so a finding means "check this", and no finding means only that these
// known shapes matched.
package crosslayer

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/srcwalk"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Tool is the Finding.Tool of these checks.
const Tool = "cross-layer"

const (
	RuleCallWithoutRoute     = "crosslayer/call-without-route"
	RuleUnknownTable         = "crosslayer/unknown-table"
	RuleClientOnlyValidation = "crosslayer/client-only-validation"
)

// frameworks are the stacks with a layer to compare. React/Next/Vue/Svelte are frontends,
// Express/Flask/FastAPI/Django backends, Prisma a schema.
var frameworks = map[string]bool{
	"express": true, "flask": true, "fastapi": true, "django": true,
	"react": true, "nextjs": true, "vue": true, "svelte": true, "prisma": true,
}

// Check is the cross-layer scanner.
type Check struct{}

// New returns the cross-layer check.
func New() *Check { return &Check{} }

func (*Check) Name() string { return Tool }

// Applies only to stacks that have a frontend, a backend or a schema; elsewhere there is nothing
// to compare and the check is not listed.
func (*Check) Applies(p engine.Project) bool {
	return slices.ContainsFunc(p.Frameworks, func(f string) bool { return frameworks[f] })
}

func (c *Check) Scan(ctx context.Context, p engine.Project) engine.Result {
	res := engine.Result{Tool: c.Name(), Categories: []engine.Category{engine.CategoryBug, engine.CategorySecurity}}
	root, err := filepath.Abs(p.Root)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot resolve project root: %v", err)
		return res
	}
	walk, err := srcwalk.CollectContext(ctx, root, func(name string) bool {
		return srcwalk.IsSource(name) || strings.EqualFold(filepath.Ext(name), ".sql")
	})
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot read the project: %v", err)
		return res
	}
	if ctx.Err() != nil {
		res.Status, res.Reason = engine.StatusNotChecked, "cancelled"
		return res
	}
	var js, py, schemas []srcwalk.File
	for _, f := range walk.Files {
		if strings.EqualFold(filepath.Ext(f.Rel), ".sql") {
			schemas = append(schemas, f)
			continue
		}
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
	var notes []string
	routes, calls := apiSurface(js, py)
	findings := missingRoutes(calls, routes)
	findings = append(findings, clientOnlyValidation(js, routes)...)
	if len(routes) == 0 || len(calls) == 0 {
		notes = append(notes, fmt.Sprintf("API calls compared with routes: %d call(s), %d route(s) found; a side with none is not checked", len(calls), len(routes)))
	}
	tableFindings, tableNotes := database(walk.Files, schemas)
	findings = append(findings, tableFindings...)
	notes = append(notes, tableNotes...)
	notes = append(notes, walk.Notes...)
	res.Findings = findings
	switch {
	case len(findings) > 0:
		res.Status = engine.StatusFail
	case len(notes) > 0:
		res.Status = engine.StatusNotChecked
	default:
		res.Status = engine.StatusPass
	}
	res.Reason = strings.Join(firstN(notes, 4), "; ")
	return res
}

func testPath(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return strings.Contains(base, "_test.") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.HasSuffix(base, "_test.go") || strings.HasPrefix(base, "test_") ||
		strings.Contains(filepath.ToSlash(rel), "/e2e/")
}

// --- API surface ----------------------------------------------------------------------------

// rawRoute is a route before its router's mount prefix is applied.
type rawRoute struct {
	method string // GET, POST, ... or ALL
	path   string
	file   string
	line   int
	mount  string // router variable the route is declared on; "" for the app itself
}

type route struct {
	method, path, file string
	line               int
}

type call struct {
	method, path, file string
	line               int
}

// apiSurface extracts backend routes and frontend calls from the source files.
func apiSurface(js, py []srcwalk.File) ([]route, []call) {
	mounts := map[string]string{}
	conflicts := map[string]bool{}
	addMount := func(k, v string) {
		if old, ok := mounts[k]; ok && old != v {
			conflicts[k] = true // two routers share a variable name: no prefix is safe
		}
		mounts[k] = v
	}
	var raw []rawRoute
	var calls []call
	var fileRoutes []route // Next.js: the path of the file is the route
	for _, f := range js {
		toks := lex.JS(string(f.Data))
		fileRoutes = append(fileRoutes, nextRoutes(f.Rel, toks)...)
		r, m := jsRoutes(toks, f.Rel)
		raw = append(raw, r...)
		for k, v := range m {
			addMount(k, v)
		}
		calls = append(calls, jsCalls(toks, f.Rel)...)
	}
	for _, f := range py {
		toks := lex.Py(string(f.Data))
		r, m := pyRoutes(toks, f.Rel)
		raw = append(raw, r...)
		for k, v := range m {
			addMount(k, v)
		}
	}
	routes := make([]route, 0, len(raw))
	for _, r := range raw {
		p := r.path
		if r.mount != "" && !conflicts[r.mount] {
			if prefix, ok := mounts[r.mount]; ok {
				p = joinPath(prefix, p)
			}
		}
		routes = append(routes, route{method: r.method, path: normalizePath(p), file: r.file, line: r.line})
	}
	return append(routes, fileRoutes...), calls
}

func joinPath(prefix, p string) string {
	switch {
	case prefix == "":
		return p
	case strings.HasSuffix(prefix, "/") && strings.HasPrefix(p, "/"):
		return prefix + p[1:]
	case !strings.HasSuffix(prefix, "/") && !strings.HasPrefix(p, "/"):
		return prefix + "/" + p
	}
	return prefix + p
}

var httpMethods = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "options": true, "head": true, "all": true}

// httpClients are objects whose .get("/x") is an HTTP call, not an Express route.
var httpClients = map[string]bool{
	"axios": true, "http": true, "https": true, "request": true, "client": true, "api": true,
	"got": true, "ky": true, "superagent": true, "fetch": true, "$": true, "jQuery": true,
}

// jsRoutes reads Express routes (app.get("/x"), router.post("/x")) and router mounts
// (app.use("/api", router)).
func jsRoutes(toks []lex.Tok, file string) ([]rawRoute, map[string]string) {
	var out []rawRoute
	mounts := map[string]string{}
	for i := 0; i+3 < len(toks); i++ {
		if toks[i].Kind != lex.Ident || !toks[i+1].IsPunct(".") || toks[i+2].Kind != lex.Ident || !toks[i+3].IsPunct("(") {
			continue
		}
		obj, method := toks[i].Text, toks[i+2].Text
		if httpClients[obj] {
			continue
		}
		arg, ok := strAt(toks, i+4)
		switch {
		case method == "use" && ok && i+6 < len(toks) && toks[i+5].IsPunct(",") && toks[i+6].Kind == lex.Ident:
			mounts[toks[i+6].Text] = joinPath(arg, mounts[toks[i+6].Text])
		case httpMethods[method] && ok:
			mount := ""
			if obj != "app" && obj != "server" {
				mount = obj
			}
			out = append(out, rawRoute{method: strings.ToUpper(method), path: arg, file: file, line: toks[i].Line, mount: mount})
		}
	}
	return out, mounts
}

// pyRoutes reads Flask (@app.route, @bp.get) and FastAPI (@router.post) decorators, plus the
// prefixes of Blueprint(url_prefix=...), APIRouter(prefix=...) and include_router(prefix=...).
func pyRoutes(toks []lex.Tok, file string) ([]rawRoute, map[string]string) {
	var out []rawRoute
	mounts := map[string]string{}
	for i := 0; i+4 < len(toks); i++ {
		// var = Blueprint(...) / var = APIRouter(...)
		if toks[i].Kind == lex.Ident && toks[i+1].IsPunct("=") && toks[i+2].Kind == lex.Ident &&
			(toks[i+2].Text == "Blueprint" || toks[i+2].Text == "APIRouter" || toks[i+2].Text == "FastAPI" || toks[i+2].Text == "Flask") &&
			toks[i+3].IsPunct("(") {
			end := matchParen(toks, i+3)
			for j := i + 4; j < end; j++ {
				if toks[j].Kind == lex.Ident && (toks[j].Text == "url_prefix" || toks[j].Text == "prefix") && toks[j+1].IsPunct("=") {
					if v, ok := strAt(toks, j+2); ok {
						mounts[toks[i].Text] = joinPath(v, mounts[toks[i].Text])
					}
				}
			}
			continue
		}
		// include_router(router, prefix="/api")
		if toks[i].IsIdent("include_router") && toks[i+1].IsPunct("(") {
			end := matchParen(toks, i+1)
			router := ""
			if i+2 < len(toks) && toks[i+2].Kind == lex.Ident {
				router = toks[i+2].Text
			}
			for j := i + 2; j < end; j++ {
				if router != "" && toks[j].IsIdent("prefix") && toks[j+1].IsPunct("=") {
					if v, ok := strAt(toks, j+2); ok {
						mounts[router] = joinPath(v, mounts[router])
					}
				}
			}
			continue
		}
		// @app.route("/x", methods=["POST"]) / @router.get("/x")
		if !toks[i].IsPunct("@") || i+4 >= len(toks) || toks[i+1].Kind != lex.Ident || !toks[i+2].IsPunct(".") ||
			toks[i+3].Kind != lex.Ident || !toks[i+4].IsPunct("(") {
			continue
		}
		obj, method := toks[i+1].Text, toks[i+3].Text
		arg, ok := strAt(toks, i+5)
		if !ok {
			continue
		}
		mount := ""
		if obj != "app" {
			mount = obj
		}
		switch {
		case method == "route":
			methods := []string{"GET"}
			end := matchParen(toks, i+4)
			for j := i + 5; j < end; j++ {
				if toks[j].IsIdent("methods") && toks[j+1].IsPunct("=") {
					methods = methods[:0]
					for k := j + 2; k < end && !toks[k].IsPunct("]"); k++ {
						if toks[k].Kind == lex.Str {
							methods = append(methods, strings.ToUpper(toks[k].Text))
						}
					}
				}
			}
			for _, m := range methods {
				out = append(out, rawRoute{method: m, path: arg, file: file, line: toks[i].Line, mount: mount})
			}
		case httpMethods[method]:
			out = append(out, rawRoute{method: strings.ToUpper(method), path: arg, file: file, line: toks[i].Line, mount: mount})
		}
	}
	return out, mounts
}

func strAt(toks []lex.Tok, i int) (string, bool) {
	if i < len(toks) && toks[i].Kind == lex.Str {
		return toks[i].Text, true
	}
	return "", false
}

// matchParen returns the index of the ")" matching the "(" at open (or len(toks)-1).
func matchParen(toks []lex.Tok, open int) int {
	depth := 0
	for j := open; j < len(toks); j++ {
		switch {
		case toks[j].IsPunct("("), toks[j].IsPunct("["), toks[j].IsPunct("{"):
			depth++
		case toks[j].IsPunct(")"), toks[j].IsPunct("]"), toks[j].IsPunct("}"):
			if depth--; depth == 0 {
				return j
			}
		}
	}
	return len(toks) - 1
}

// jsCalls reads fetch("..."), axios.get("..."), $.ajax({url: ..., type: ...}) and
// xhr.open("GET", "...").
func jsCalls(toks []lex.Tok, file string) []call {
	var out []call
	for i := 0; i+2 < len(toks); i++ {
		switch {
		case toks[i].IsIdent("fetch") && toks[i+1].IsPunct("("):
			p, ok := pathExpr(toks, i+2)
			if !ok {
				continue
			}
			method := "GET"
			end := matchParen(toks, i+1)
			for j := i + 2; j < end; j++ {
				if toks[j].IsIdent("method") && toks[j+1].IsPunct(":") {
					if v, ok := strAt(toks, j+2); ok {
						method = strings.ToUpper(v)
					}
				}
			}
			out = append(out, call{method: method, path: p, file: file, line: toks[i].Line})
		case toks[i].IsIdent("axios") && toks[i+1].IsPunct(".") && toks[i+2].Kind == lex.Ident && toks[i+3].IsPunct("("):
			method := strings.ToUpper(toks[i+2].Text)
			if method == "REQUEST" || method == "CREATE" {
				continue
			}
			if p, ok := pathExpr(toks, i+4); ok {
				out = append(out, call{method: method, path: p, file: file, line: toks[i].Line})
			}
		case toks[i].IsIdent("open") && toks[i+1].IsPunct("(") && toks[i+2].Kind == lex.Str && toks[i+3].IsPunct(","):
			if p, ok := strAt(toks, i+4); ok {
				out = append(out, call{method: strings.ToUpper(toks[i+2].Text), path: p, file: file, line: toks[i].Line})
			}
		}
		// $.ajax({url: "/x", type: "POST"}) and axios({url: "/x", method: "post"})
		if toks[i].Kind == lex.Ident && (toks[i].Text == "ajax" || toks[i].Text == "axios") && toks[i+1].IsPunct("(") {
			end := matchParen(toks, i+1)
			path, method := "", "GET"
			for j := i + 2; j < end; j++ {
				if toks[j].Kind != lex.Ident || !toks[j+1].IsPunct(":") {
					continue
				}
				v, ok := strAt(toks, j+2)
				if !ok {
					continue
				}
				switch toks[j].Text {
				case "url":
					path = v
				case "method", "type":
					method = strings.ToUpper(v)
				}
			}
			if path != "" {
				out = append(out, call{method: method, path: path, file: file, line: toks[i].Line})
			}
		}
	}
	return out
}

// pathExpr reads a string or template literal as a path: template expressions become ":".
func pathExpr(toks []lex.Tok, i int) (string, bool) {
	if i >= len(toks) || toks[i].Kind != lex.Str {
		return "", false
	}
	var b strings.Builder
	b.WriteString(toks[i].Text)
	for j := i + 1; j < len(toks) && !toks[j].IsPunct(",") && !toks[j].IsPunct(")") && !toks[j].IsPunct(";"); j++ {
		switch toks[j].Kind {
		case lex.Str:
			b.WriteString(toks[j].Text)
		case lex.Ident:
			if !strings.HasSuffix(b.String(), ":") {
				b.WriteString(":")
			}
		}
	}
	return b.String(), true
}

// normalizePath makes routes and calls comparable: no query or fragment, every placeholder
// (${id}, {{ id }}, {id}, <id>, :id, %s) becomes one ":" segment.
var placeholder = regexp.MustCompile(`\$\{[^}]*\}|\{\{[^}]*\}\}|\{[^}]*\}|<[^>]*>|%[sdv]`)

// staticExt are paths that are assets, not API endpoints.
var staticExt = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true, ".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".svg": true, ".ico": true, ".webp": true, ".woff": true, ".woff2": true, ".ttf": true, ".html": true,
}

func normalizePath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if u, err := url.Parse(p); err == nil && u.Path != "" {
		p = u.Path
	}
	p = placeholder.ReplaceAllString(p, ":")
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if strings.HasPrefix(s, ":") {
			segs[i] = ":"
		}
	}
	out := strings.Join(segs, "/")
	if len(out) > 1 {
		out = strings.TrimSuffix(out, "/")
	}
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	return out
}

// missingRoutes reports each unique call whose method and path match no route.
func missingRoutes(calls []call, routes []route) []engine.Finding {
	var out []engine.Finding
	seen := map[string]bool{}
	sort.Slice(calls, func(i, j int) bool {
		if calls[i].path != calls[j].path {
			return calls[i].path < calls[j].path
		}
		return calls[i].method < calls[j].method
	})
	for _, c := range calls {
		if seen[c.method+" "+c.path] {
			continue
		}
		seen[c.method+" "+c.path] = true
		if externalCall(c.path) || staticExt[strings.ToLower(filepath.Ext(c.path))] {
			continue
		}
		if slices.ContainsFunc(routes, func(r route) bool { return match(c, r) }) {
			continue
		}
		out = append(out, engine.Finding{
			ID:       fmt.Sprintf("%s|%s|%s %s|%s:%d", Tool, RuleCallWithoutRoute, c.method, c.path, c.file, c.line),
			Tool:     Tool,
			RuleID:   RuleCallWithoutRoute,
			Title:    fmt.Sprintf("API call %s %s has no matching backend route", c.method, c.path),
			Risk:     "The frontend calls an endpoint the backend does not define (or defines elsewhere): the request fails at runtime, or it silently reaches a different handler.",
			Solution: "Add the route (with the same method and path) or fix the call. Check for a typo, a renamed route, or a router that is never mounted.",
			Severity: engine.SeverityMedium,
			Category: engine.CategoryBug,
			Location: engine.Location{File: c.file, Line: c.line},
		})
	}
	return out
}

// externalCall reports absolute URLs: they name another origin, not this backend.
func externalCall(p string) bool {
	return strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") || strings.HasPrefix(p, "//")
}

// match compares one call with one route segment by segment; ":" matches any one segment, and a
// route's catch-all marker (Next.js [...rest] / [[...rest]]) matches the rest of the path.
func match(c call, r route) bool {
	if r.method != "ALL" && c.method != r.method {
		return false
	}
	cs, rs := strings.Split(c.path, "/"), strings.Split(r.path, "/")
	for i, seg := range rs {
		if seg == restOne || seg == restZero {
			// The marker is the last segment; it needs at least one (restOne) or any number of
			// call segments left. The path before it must have matched already.
			return len(cs) > i || (seg == restZero && len(cs) == i)
		}
		if i >= len(cs) {
			return false
		}
		if cs[i] != seg && cs[i] != ":" && seg != ":" {
			return false
		}
	}
	return len(cs) == len(rs)
}

// --- database -------------------------------------------------------------------------------

var (
	sqlFrom     = regexp.MustCompile("(?i)\\b(?:from|join|into|update)\\s+[\"`]?([a-z_][a-z0-9_]*)")
	createTable = regexp.MustCompile("(?i)\\bcreate\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?[\"`]?([a-z_][a-z0-9_]*)")
	tablename   = regexp.MustCompile(`__tablename__\s*=\s*["']([a-z_][a-z0-9_]*)["']`)
	sqlLike     = regexp.MustCompile(`(?i)\b(select|insert\s+into|update\s+\w+\s+set|delete\s+from)\b`)
)

// reservedTables are SQL keywords and common CTE names that follow FROM/JOIN but are not tables.
var reservedTables = map[string]bool{"select": true, "where": true, "values": true, "set": true, "dual": true, "lateral": true, "unnest": true, "generate_series": true}

// database compares SQL table names used in code with the schema's definitions.
func database(files, schemas []srcwalk.File) ([]engine.Finding, []string) {
	known := map[string]bool{}
	for _, f := range files {
		ext := strings.ToLower(filepath.Ext(f.Rel))
		if ext != ".py" && ext != ".js" && ext != ".ts" {
			continue
		}
		for _, g := range tablename.FindAllStringSubmatchIndex(string(f.Data), -1) {
			known[strings.ToLower(string(f.Data[g[2]:g[3]]))] = true
		}
	}
	defs := len(known)
	for _, f := range schemas {
		for _, g := range createTable.FindAllStringSubmatch(string(f.Data), -1) {
			known[strings.ToLower(g[1])] = true
			defs++
		}
	}
	var out []engine.Finding
	type usedTable struct {
		name, file string
		line       int
	}
	var queried []usedTable
	for _, f := range files {
		if !srcwalk.IsSource(f.Rel) {
			continue
		}
		for _, tok := range tokensOf(f) {
			if tok.Kind != lex.Str || !sqlLike.MatchString(tok.Text) {
				continue
			}
			for _, g := range sqlFrom.FindAllStringSubmatch(tok.Text, -1) {
				name := strings.ToLower(g[1])
				if reservedTables[name] {
					continue
				}
				queried = append(queried, usedTable{name, f.Rel, tok.Line})
			}
		}
	}
	if len(queried) > 0 && defs == 0 {
		// Without a schema there is nothing to compare against: the tables are unknown, not wrong.
		return nil, []string{"database queries found but no schema (CREATE TABLE / __tablename__) to compare them with"}
	}
	for _, q := range queried {
		if known[q.name] {
			continue
		}
		out = append(out, engine.Finding{
			ID:   fmt.Sprintf("%s|%s|%s|%s:%d", Tool, RuleUnknownTable, q.name, q.file, q.line),
			Tool: Tool, RuleID: RuleUnknownTable,
			Title:    fmt.Sprintf("Query uses table %q, which the schema does not define", q.name),
			Risk:     "The query references a table that no schema or model creates: it fails at runtime, or the code and the database have drifted apart.",
			Solution: "Add the table to the schema (migration/model) or fix the query. Check for a renamed table.",
			Severity: engine.SeverityMedium,
			Category: engine.CategoryBug,
			Location: engine.Location{File: q.file, Line: q.line},
		})
	}
	return out, nil
}

func tokensOf(f srcwalk.File) []lex.Tok {
	if srcwalk.Lang(f.Rel) == "py" {
		return lex.Py(string(f.Data))
	}
	return lex.JS(string(f.Data))
}

func firstN(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
