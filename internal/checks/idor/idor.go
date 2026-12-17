// Package idor holds a built-in heuristic check for authorization holes (IDOR): an API route
// handler that reads, updates or deletes a database record by an id taken from the request
// without any owner/session check in the same handler.
//
// It reads source tokens only (never runs project code). It is explicitly a heuristic, not
// data-flow analysis: checks done in middleware or helper functions are invisible, and a handler
// that merely mentions a user/session is trusted. The finding title says "(heuristic)".
package idor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/srcwalk"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Tool is the Finding.Tool of this check.
const Tool = "idor"

// RuleUnscopedID is reported when a route handler uses a request id in a database lookup with
// no owner/user/session check visible in that handler.
const RuleUnscopedID = "idor/unscoped-id-access"

// Check is the IDOR heuristic scanner.
type Check struct{}

// New returns the IDOR check.
func New() *Check { return &Check{} }

func (*Check) Name() string { return Tool }

// Applies: only for a detected Next.js or Express app. Other stacks have no JS route handlers
// to inspect here, so the check is not listed (as with Biome and Ruff) rather than counted as a
// check that did not run.
func (*Check) Applies(p engine.Project) bool {
	root, err := filepath.Abs(p.Root)
	if err != nil {
		return false
	}
	return detectStack(root, p.Frameworks)
}

func detectStack(root string, frameworks []string) bool {
	for _, f := range frameworks {
		switch strings.ToLower(f) {
		case "nextjs", "next", "express":
			return true
		}
	}
	for name := range packageDeps(root) {
		if name == "next" || name == "express" {
			return true
		}
	}
	return false
}

func packageDeps(root string) map[string]bool {
	out := map[string]bool{}
	p := filepath.Join(root, "package.json")
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return out
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return out
	}
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(data, &pkg) != nil {
		return out
	}
	for name := range pkg.Dependencies {
		out[name] = true
	}
	for name := range pkg.DevDependencies {
		out[name] = true
	}
	return out
}

var (
	nextAppRoute  = regexp.MustCompile(`(^|/)app/.*/route\.(js|jsx|ts|tsx|mjs|cjs)$`)
	nextPagesAPI  = regexp.MustCompile(`(^|/)pages/api/.*\.(js|jsx|ts|tsx|mjs|cjs)$`)
	jsSourceNames = srcwalk.IsSource
)

func (c *Check) Scan(ctx context.Context, p engine.Project) engine.Result {
	res := engine.Result{Tool: c.Name(), Categories: []engine.Category{engine.CategorySecurity}}
	root, err := filepath.Abs(p.Root)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot resolve project root: %v", err)
		return res
	}
	if !detectStack(root, p.Frameworks) {
		res.Status, res.Reason = engine.StatusNotChecked, "no Next.js or Express app detected; IDOR was not checked"
		return res
	}
	walk, err := srcwalk.CollectContext(ctx, root, jsSourceNames)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot read the project: %v", err)
		return res
	}
	if ctx.Err() != nil {
		res.Status, res.Reason = engine.StatusNotChecked, "cancelled"
		return res
	}
	var js []srcwalk.File
	for _, f := range walk.Files {
		if srcwalk.Lang(f.Rel) == "js" && !testPath(f.Rel) {
			js = append(js, f)
		}
	}
	if len(js) == 0 {
		res.Status, res.Reason = engine.StatusNotChecked, "a JavaScript/TypeScript web stack was detected but no JavaScript/TypeScript source file was found"
		return res
	}
	routes := 0
	for _, f := range js {
		rel := filepath.ToSlash(f.Rel)
		nextFile := nextAppRoute.MatchString(rel) || nextPagesAPI.MatchString(rel)
		toks := lex.JS(string(f.Data))
		regions := routeRegions(toks, nextFile)
		if len(regions) == 0 {
			continue
		}
		routes += len(regions)
		res.Findings = append(res.Findings, analyzeRegions(f.Rel, regions)...)
	}
	if routes == 0 {
		res.Status, res.Reason = engine.StatusNotChecked, "no API route handlers were found; IDOR was not checked"
		return res
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i].Location, res.Findings[j].Location
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return res.Findings[i].Title < res.Findings[j].Title
	})
	res.Findings = slices.CompactFunc(res.Findings, func(a, b engine.Finding) bool {
		return a.Key() == b.Key() && a.Title == b.Title
	})
	res.Status = engine.StatusPass
	if len(res.Findings) > 0 {
		res.Status = engine.StatusFail
	}
	if len(walk.Notes) > 0 {
		res.Reason = "not analysed: " + strings.Join(walk.Notes, "; ")
	}
	return res
}

func testPath(rel string) bool {
	l := strings.ToLower(rel)
	for _, d := range strings.Split(filepath.ToSlash(filepath.Dir(l)), "/") {
		switch d {
		case "test", "tests", "__tests__", "testdata", "e2e", "spec", "specs", "__mocks__":
			return true
		}
	}
	base := filepath.Base(l)
	return strings.Contains(base, ".test.") || strings.Contains(base, ".spec.")
}

// region is one route handler's token slice and its HTTP method.
type region struct {
	method string
	toks   []lex.Tok
}

var httpMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
	"HEAD": true, "OPTIONS": true,
}

// routeRegions finds exported Next.js route handlers or Express-style route registrations.
func routeRegions(toks []lex.Tok, nextFile bool) []region {
	if nextFile {
		return nextRegions(toks)
	}
	return expressRegions(toks)
}

// nextRegions splits a Next.js route file on exported HTTP method handlers. Exports are the
// natural boundary in app-router route files; a default export (pages/api) covers the whole file.
func nextRegions(toks []lex.Tok) []region {
	var starts []int
	for i := 0; i < len(toks); i++ {
		if !toks[i].IsIdent("export") {
			continue
		}
		method, ok := exportedMethod(toks, i)
		if !ok {
			if i+1 < len(toks) && toks[i+1].IsIdent("default") {
				starts = append(starts, i)
			}
			continue
		}
		_ = method
		starts = append(starts, i)
	}
	if len(starts) == 0 {
		return nil
	}
	var out []region
	for k, start := range starts {
		end := len(toks)
		if k+1 < len(starts) {
			end = starts[k+1]
		}
		method, ok := exportedMethod(toks, start)
		if !ok {
			if start+1 < end && toks[start+1].IsIdent("default") {
				method = "ALL"
			} else {
				continue
			}
		}
		out = append(out, region{method: method, toks: toks[start:end]})
	}
	return out
}

// exportedMethod reads the handler name of `export [async] function GET`, `export const POST =`
// or `export async function handler` (ALL for unrecognised names).
func exportedMethod(toks []lex.Tok, i int) (string, bool) {
	j := i + 1
	if j < len(toks) && toks[j].IsIdent("async") {
		j++
	}
	if j >= len(toks) {
		return "", false
	}
	var name string
	switch {
	case toks[j].IsIdent("function"):
		j++
		if j < len(toks) && toks[j].Kind == lex.Ident {
			name = toks[j].Text
		}
	case toks[j].IsIdent("const") || toks[j].IsIdent("let") || toks[j].IsIdent("var"):
		j++
		if j < len(toks) && toks[j].Kind == lex.Ident {
			name = toks[j].Text
		}
	default:
		return "", false
	}
	if name == "" {
		return "", false
	}
	up := strings.ToUpper(name)
	if httpMethods[up] {
		return up, true
	}
	// A named handler that is not an HTTP verb (pages/api `export default`) is ALL.
	if name == "handler" {
		return "ALL", true
	}
	return "", false
}

// expressRegions finds `app.get('/notes/:id', handler)` / `router.delete(...)` calls.
func expressRegions(toks []lex.Tok) []region {
	var out []region
	for i := 0; i+4 < len(toks); i++ {
		if toks[i].Kind != lex.Ident || !isRouterReceiver(toks[i].Text) {
			continue
		}
		if !toks[i+1].IsPunct(".") || toks[i+2].Kind != lex.Ident {
			continue
		}
		method := strings.ToUpper(toks[i+2].Text)
		if !httpMethods[method] && method != "ALL" {
			continue
		}
		if !toks[i+3].IsPunct("(") || toks[i+4].Kind != lex.Str {
			continue
		}
		end := matching(toks, i+3)
		if end < 0 {
			continue
		}
		out = append(out, region{method: method, toks: toks[i : end+1]})
		i = end
	}
	return out
}

func isRouterReceiver(name string) bool {
	switch strings.ToLower(name) {
	case "app", "router", "server", "api":
		return true
	}
	return false
}

func matching(toks []lex.Tok, open int) int {
	pairs := map[string]string{"(": ")", "[": "]", "{": "}"}
	openCh, ok := toks[open].Text, toks[open].Kind == lex.Punct
	if !ok {
		return -1
	}
	closeCh, ok := pairs[openCh]
	if !ok {
		return -1
	}
	depth := 0
	for i := open; i < len(toks) && i < open+4000; i++ {
		if toks[i].Kind != lex.Punct {
			continue
		}
		switch toks[i].Text {
		case openCh:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func analyzeRegions(file string, regions []region) []engine.Finding {
	var out []engine.Finding
	for _, r := range regions {
		out = append(out, analyzeRegion(file, r)...)
	}
	return out
}

// analyzeRegion reports one finding per handler that takes an id from the request, uses it in a
// database call, and has no owner/user/session check anywhere in the handler.
func analyzeRegion(file string, r region) []engine.Finding {
	if !hasRequestID(r.toks) || hasOwnerCheck(r.toks) {
		return nil
	}
	opIndex, table := findDBOp(r.toks)
	if opIndex < 0 {
		return nil
	}
	if table == "" {
		table = "record"
	}
	loc := engine.Location{File: file, Line: r.toks[opIndex].Line}
	line := r.toks[opIndex].Line
	if line == 0 {
		line = r.toks[0].Line
		loc.Line = line
	}
	method := r.method
	if method == "" || method == "ALL" {
		method = "Route"
	}
	verb := "reads"
	switch method {
	case "DELETE":
		verb = "deletes"
	case "PUT", "PATCH", "POST":
		verb = "updates"
	}
	title := fmt.Sprintf("Possible IDOR (heuristic): %s %s %q by request id with no owner check", method, verb, table)
	return []engine.Finding{{
		ID:       fmt.Sprintf("%s|%s|%s", Tool, RuleUnscopedID, loc),
		Tool:     Tool,
		RuleID:   RuleUnscopedID,
		Title:    title,
		Severity: engine.SeverityHigh,
		Category: engine.CategorySecurity,
		Location: loc,
		Subject:  method,
		CWE:      []string{"CWE-639"},
		OWASP:    []string{"A01:2021"},
		Risk: "The id comes from the request and the database call is not limited to the signed-in user. " +
			"Anyone who guesses or sees another record's id can read or change data that belongs to a different user. " +
			"(Heuristic: it checks for an id from the request in a database call and for any session/owner check in the same handler; it cannot see checks added in middleware or helper functions.)",
		Solution: "Look up the signed-in user on the server and scope the query to that user (for example add " +
			"`.eq(\"user_id\", user.id)` or `where({ id, userId: user.id })`), then return 404 when the row is not theirs. " +
			"Object-level authorization belongs in the API route, not only in the UI.",
	}}
}

func hasRequestID(toks []lex.Tok) bool {
	for i := 0; i < len(toks); i++ {
		if requestIDAt(toks, i) > i {
			return true
		}
	}
	// const { id } = params / req.params / await params
	for i := 0; i+4 < len(toks); i++ {
		if !toks[i].IsPunct("{") {
			continue
		}
		closeIdx := matching(toks, i)
		if closeIdx < 0 || closeIdx-i > 25 {
			continue
		}
		hasID := false
		for j := i + 1; j < closeIdx; j++ {
			if toks[j].Kind == lex.Ident && idish(toks[j].Text) {
				hasID = true
				break
			}
		}
		if !hasID || closeIdx+1 >= len(toks) || !toks[closeIdx+1].IsPunct("=") {
			continue
		}
		j := closeIdx + 2
		if j < len(toks) && toks[j].IsIdent("await") {
			j++
		}
		if j < len(toks) && toks[j].IsIdent("params") {
			return true
		}
		if j+2 < len(toks) && toks[j].Kind == lex.Ident && toks[j+1].IsPunct(".") && toks[j+2].IsIdent("params") {
			return true
		}
	}
	return false
}

// requestIDAt reports the index after a request-id expression starting at i, or i if none.
// Matches params.id, req.params.id, request.params.id, ctx.params.noteId, req.query.id.
func requestIDAt(toks []lex.Tok, i int) int {
	if toks[i].Kind != lex.Ident {
		return i
	}
	switch toks[i].Text {
	case "params":
		if i+2 < len(toks) && toks[i+1].IsPunct(".") && toks[i+2].Kind == lex.Ident && idish(toks[i+2].Text) {
			return i + 3
		}
	case "req", "request", "ctx", "context":
		if i+4 < len(toks) && toks[i+1].IsPunct(".") {
			mid := toks[i+2].Text
			if (mid == "params" || mid == "query") && toks[i+2].Kind == lex.Ident &&
				toks[i+3].IsPunct(".") && toks[i+4].Kind == lex.Ident && idish(toks[i+4].Text) {
				return i + 5
			}
		}
	}
	return i
}

// idish: id or a camelCase entity id such as noteId / postId. userId is also an id taken from
// the request; a proper handler will pass the session check, which hasOwnerCheck looks for.
func idish(name string) bool {
	if name == "id" || name == "ID" {
		return true
	}
	return len(name) > 2 && strings.HasSuffix(name, "Id") || len(name) > 2 && strings.HasSuffix(name, "ID")
}

// hasOwnerCheck is deliberately generous: any mention of user/owner/session/auth in the handler
// suppresses the finding, because the check is a heuristic and a false alarm is worse than a
// missed one where a check exists.
func hasOwnerCheck(toks []lex.Tok) bool {
	for _, t := range toks {
		if t.Kind != lex.Ident {
			continue
		}
		l := strings.ToLower(t.Text)
		switch l {
		case "user", "owner", "session", "auth", "currentuser", "getuser", "getuserauth",
			"getserversession", "getsession", "user_id", "userid", "owner_id", "ownerid":
			return true
		}
	}
	return false
}

var dbMethods = map[string]bool{
	"findById": true, "findByPk": true, "findOne": true, "findUnique": true, "findFirst": true,
	"findByIdAndUpdate": true, "findByIdAndDelete": true, "findOneAndUpdate": true,
	"deleteOne": true, "deleteMany": true, "updateOne": true, "updateMany": true,
	"doc": true, "where": true, "delete": true, "remove": true,
}

// findDBOp returns the index of the database operation token and the table name (if it can be
// read from a nearby `.from("notes")` / `.model("notes")` / `.collection("notes")`).
func findDBOp(toks []lex.Tok) (int, string) {
	table := ""
	// A `.from("notes")` earlier in the handler names the row set for Supabase builders.
	for i := 0; i+3 < len(toks); i++ {
		if toks[i].IsPunct(".") && toks[i+1].IsIdent("from") && toks[i+2].IsPunct("(") && toks[i+3].Kind == lex.Str {
			table = toks[i+3].Text
		}
		if toks[i].IsPunct(".") && (toks[i+1].IsIdent("model") || toks[i+1].IsIdent("collection")) &&
			toks[i+2].IsPunct("(") && toks[i+3].Kind == lex.Str {
			table = toks[i+3].Text
		}
	}
	for i := 0; i+3 < len(toks); i++ {
		if !toks[i].IsPunct(".") || toks[i+1].Kind != lex.Ident || !toks[i+2].IsPunct("(") {
			continue
		}
		name := toks[i+1].Text
		if name == "eq" {
			// .eq("id", params.id)
			if toks[i+3].Kind == lex.Str && strings.EqualFold(toks[i+3].Text, "id") {
				end := matching(toks, i+2)
				if end < 0 {
					end = min(len(toks), i+20)
				}
				rest := i + 4
				if rest < len(toks) && toks[rest].IsPunct(",") {
					rest++
				}
				if rest < end && hasIDUse(toks[rest:end]) {
					return i + 1, table
				}
			}
			continue
		}
		if !dbMethods[name] {
			continue
		}
		end := matching(toks, i+2)
		if end < 0 {
			end = min(len(toks), i+30)
		}
		args := toks[i+2 : end+1]
		if hasIDUse(args) {
			return i + 1, table
		}
	}
	return -1, table
}

// hasIDUse checks a call's arguments for a request id expression, an `id:` key, or a bare idish
// identifier (for `const { id } = params` handlers).
func hasIDUse(args []lex.Tok) bool {
	for i := 0; i < len(args); i++ {
		if requestIDAt(args, i) > i {
			return true
		}
	}
	for _, t := range args {
		if t.Kind == lex.Ident && idish(t.Text) {
			return true
		}
	}
	return false
}
