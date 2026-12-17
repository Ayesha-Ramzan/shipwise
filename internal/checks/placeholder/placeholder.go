// Package placeholder holds the built-in checks for stub and placeholder code left in production:
// auth functions that always return true, hard-coded passwords/credentials, stack traces sent to
// clients, TODO/FIXME comments, mock data, and Python debug mode.
//
// The checks are read-only token/text heuristics over JS/TS and Python source (never run project
// code) and never repeat a secret value in a finding.
package placeholder

import (
	"context"
	"fmt"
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
const Tool = "placeholder"

const (
	RuleStubAuth             = "placeholder/stub-auth"
	RuleHardcodedCredential  = "placeholder/hardcoded-credential"
	RuleStackTraceToClient   = "placeholder/stack-trace-to-client"
	RuleDebugEnabled         = "placeholder/debug-enabled"
	RuleTODOInProduction     = "placeholder/todo-in-production"
	RuleMockDataInProduction = "placeholder/mock-data"
)

// Check is the placeholder-code scanner.
type Check struct{}

// New returns the placeholder check.
func New() *Check { return &Check{} }

func (*Check) Name() string { return Tool }

// Applies: only when at least one JS/TS or Python source file (outside test folders) exists.
func (*Check) Applies(p engine.Project) bool {
	root, err := filepath.Abs(p.Root)
	if err != nil {
		return false
	}
	files, err := sourceFiles(context.Background(), root)
	return err == nil && len(files) > 0
}

func sourceFiles(ctx context.Context, root string) ([]srcwalk.File, error) {
	walk, err := srcwalk.CollectContext(ctx, root, srcwalk.IsSource)
	if err != nil {
		return nil, err
	}
	var out []srcwalk.File
	for _, f := range walk.Files {
		if !testPath(f.Rel) {
			out = append(out, f)
		}
	}
	return out, nil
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
	return strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py") || base == "conftest.py"
}

func (c *Check) Scan(ctx context.Context, p engine.Project) engine.Result {
	res := engine.Result{Tool: c.Name(), Categories: []engine.Category{engine.CategorySecurity, engine.CategorySecret, engine.CategoryBug}}
	root, err := filepath.Abs(p.Root)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot resolve project root: %v", err)
		return res
	}
	walk, err := srcwalk.CollectContext(ctx, root, srcwalk.IsSource)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot read the project: %v", err)
		return res
	}
	if ctx.Err() != nil {
		res.Status, res.Reason = engine.StatusNotChecked, "cancelled"
		return res
	}
	checked := 0
	for _, f := range walk.Files {
		if testPath(f.Rel) {
			continue
		}
		lang := srcwalk.Lang(f.Rel)
		if lang == "" {
			continue
		}
		checked++
		var toks []lex.Tok
		if lang == "py" {
			toks = lex.Py(string(f.Data))
		} else {
			toks = lex.JS(string(f.Data))
		}
		res.Findings = append(res.Findings, scanFile(f.Rel, lang, string(f.Data), toks)...)
	}
	if checked == 0 {
		res.Status, res.Reason = engine.StatusNotChecked, "no JavaScript/TypeScript or Python source file was found"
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
		return res.Findings[i].RuleID < res.Findings[j].RuleID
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

func scanFile(file, lang, src string, toks []lex.Tok) []engine.Finding {
	var out []engine.Finding
	out = append(out, scanTODO(file, lang, src)...)
	out = append(out, scanStubAuth(file, lang, toks)...)
	out = append(out, scanHardcoded(file, lang, toks)...)
	out = append(out, scanStackTrace(file, lang, toks)...)
	if lang == "py" {
		out = append(out, scanDebug(file, toks)...)
	}
	out = append(out, scanMockData(file, lang, toks)...)
	return out
}

// --- findings ----------------------------------------------------------------------------------

func makeFinding(rule string, sev engine.Severity, cat engine.Category, loc engine.Location, title, risk, solution string, cwes ...string) engine.Finding {
	return engine.Finding{
		ID: fmt.Sprintf("%s|%s|%s", Tool, rule, loc), Tool: Tool, RuleID: rule,
		Title: title, Risk: risk, Solution: solution,
		Severity: sev, Category: cat, Location: loc, CWE: cwes,
	}
}

// --- auth stub ---------------------------------------------------------------------------------

var authNameRe = regexp.MustCompile(`(?i)(auth|login|signin|password|passwd|verify|validate|isadmin|isallowed|canaccess|require)`)

func authish(name string) bool { return authNameRe.MatchString(name) }

// scanStubAuth finds auth-looking functions whose whole body is `return true` / `return True`.
func scanStubAuth(file, lang string, toks []lex.Tok) []engine.Finding {
	var out []engine.Finding
	if lang == "py" {
		for i := 0; i+3 < len(toks); i++ {
			if !toks[i].IsIdent("def") || toks[i+1].Kind != lex.Ident || !authish(toks[i+1].Text) {
				continue
			}
			nameIdx := i + 1
			open := i + 2
			if !toks[open].IsPunct("(") {
				continue
			}
			closeIdx := matching(toks, open)
			if closeIdx < 0 || closeIdx+1 >= len(toks) || !toks[closeIdx+1].IsPunct(":") {
				continue
			}
			j := closeIdx + 2
			if j+1 < len(toks) && toks[j].IsIdent("return") && (toks[j+1].IsIdent("True") || toks[j+1].IsIdent("true")) {
				out = append(out, stubAuthFinding(file, toks[nameIdx], toks[j]))
			}
		}
		return out
	}
	for i := 0; i < len(toks); i++ {
		if toks[i].IsIdent("function") && i+2 < len(toks) && toks[i+1].Kind == lex.Ident && authish(toks[i+1].Text) {
			nameIdx := i + 1
			open := i + 2
			if !toks[open].IsPunct("(") {
				continue
			}
			closeIdx := matching(toks, open)
			if closeIdx < 0 || closeIdx+1 >= len(toks) || !toks[closeIdx+1].IsPunct("{") {
				continue
			}
			bodyEnd := matching(toks, closeIdx+1)
			if bodyEnd < 0 {
				continue
			}
			body := trimSemicolons(toks[closeIdx+2 : bodyEnd])
			if len(body) == 2 && body[0].IsIdent("return") && body[1].IsIdent("true") {
				out = append(out, stubAuthFinding(file, toks[nameIdx], body[0]))
			}
		}
		// const checkPassword = (...) => true; or => { return true; }
		if toks[i].Kind == lex.Ident && authish(toks[i].Text) && i+1 < len(toks) && toks[i+1].IsPunct("=") {
			arrow := -1
			for j := i + 2; j < len(toks) && j < i+50; j++ {
				// The lexer emits punctuation one byte at a time, so `=>` is "=" then ">".
				if j+1 < len(toks) && toks[j].IsPunct("=") && toks[j+1].IsPunct(">") {
					arrow = j + 1
					break
				}
				if toks[j].IsPunct(";") || toks[j].IsIdent("function") {
					break
				}
			}
			if arrow < 0 || arrow+1 >= len(toks) {
				continue
			}
			body := toks[arrow+1 : min(len(toks), arrow+30)]
			body = trimSemicolons(body)
			if len(body) == 1 && body[0].IsIdent("true") {
				out = append(out, stubAuthFinding(file, toks[i], body[0]))
			} else if len(body) >= 2 && body[0].IsPunct("{") {
				if end := matching(body, 0); end > 0 {
					inner := trimSemicolons(body[1:end])
					if len(inner) == 2 && inner[0].IsIdent("return") && inner[1].IsIdent("true") {
						out = append(out, stubAuthFinding(file, toks[i], inner[0]))
					}
				}
			}
		}
	}
	return out
}

func trimSemicolons(toks []lex.Tok) []lex.Tok {
	for len(toks) > 0 && toks[len(toks)-1].IsPunct(";") {
		toks = toks[:len(toks)-1]
	}
	return toks
}

func stubAuthFinding(file string, nameTok, retTok lex.Tok) engine.Finding {
	loc := engine.Location{File: file, Line: retTok.Line}
	if loc.Line == 0 {
		loc.Line = nameTok.Line
	}
	f := makeFinding(RuleStubAuth, engine.SeverityHigh, engine.CategorySecurity, loc,
		fmt.Sprintf("Auth function %s always returns true (placeholder auth)", nameTok.Text),
		"The function accepts every caller regardless of the password, token or role. Anyone can get past this check; this is a stub left in production, not real authentication.",
		"Replace the stub with real authentication (check the password hash or token signature and return false on mismatch), or remove the route until it is implemented.", "CWE-287")
	f.Subject = nameTok.Text
	return f
}

// --- hard-coded credentials --------------------------------------------------------------------

var credNameRe = regexp.MustCompile(`(?i)(password|passwd|pwd|passcode|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|token|credential)`)

func credentialish(name string) bool { return credNameRe.MatchString(name) }

func scanHardcoded(file, lang string, toks []lex.Tok) []engine.Finding {
	var out []engine.Finding
	seen := map[string]bool{}
	add := func(nameTok, valTok lex.Tok, name string) {
		if valTok.Text == "" {
			return
		}
		loc := engine.Location{File: file, Line: nameTok.Line}
		if loc.Line == 0 {
			loc.Line = valTok.Line
		}
		key := loc.String() + "|" + name
		if seen[key] {
			return
		}
		seen[key] = true
		kind := "credential"
		lower := strings.ToLower(name)
		if strings.Contains(lower, "pass") || strings.Contains(lower, "pwd") {
			kind = "password"
		}
		f := makeFinding(RuleHardcodedCredential, engine.SeverityHigh, engine.CategorySecret, loc,
			fmt.Sprintf("Hard-coded %s in %s", kind, name),
			"A secret value is written directly in the source. Anyone with the code, or anyone who can read a client bundle, has the credential, and rotating it means editing the code.",
			"Move the value to an environment variable or a secrets manager, read it at runtime, and rotate the exposed value.", "CWE-798")
		f.Subject = name
		out = append(out, f)
	}
	if lang == "py" {
		for i := 0; i+2 < len(toks); i++ {
			if toks[i].Kind != lex.Ident || !credentialish(toks[i].Text) {
				continue
			}
			if toks[i+1].IsPunct("=") && toks[i+2].Kind == lex.Str {
				add(toks[i], toks[i+2], toks[i].Text)
			}
		}
		return out
	}
	for i := 0; i+3 < len(toks); i++ {
		if toks[i].Kind != lex.Ident || toks[i].Text != "const" && toks[i].Text != "let" && toks[i].Text != "var" {
			continue
		}
		if toks[i+1].Kind != lex.Ident || !credentialish(toks[i+1].Text) {
			continue
		}
		// Skip an optional TypeScript type annotation before `=`.
		j := i + 2
		if j < len(toks) && toks[j].IsPunct(":") {
			for j < len(toks) && j < i+12 && !toks[j].IsPunct("=") && !toks[j].IsPunct(";") {
				j++
			}
		}
		if j+1 < len(toks) && toks[j].IsPunct("=") && toks[j+1].Kind == lex.Str {
			add(toks[i+1], toks[j+1], toks[i+1].Text)
		}
	}
	return out
}

// --- stack trace to client ---------------------------------------------------------------------

func scanStackTrace(file, lang string, toks []lex.Tok) []engine.Finding {
	var out []engine.Finding
	if lang == "py" {
		for i := 0; i+3 < len(toks); i++ {
			if toks[i].IsIdent("traceback") && toks[i+1].IsPunct(".") && (toks[i+2].IsIdent("format_exc") || toks[i+2].IsIdent("format_exception")) {
				loc := engine.Location{File: file, Line: toks[i].Line}
				f := makeFinding(RuleStackTraceToClient, engine.SeverityMedium, engine.CategorySecurity, loc,
					"Traceback is formatted in application code and may be sent to the client",
					"Internal tracebacks expose file paths, library versions and code structure; returning them in an error response helps an attacker map the app. (Heuristic: any traceback formatting in server code is flagged; it may only be logged.)",
					"Log the error on the server and return a generic error message and request id to the client.", "CWE-209")
				f.Subject = "traceback"
				out = append(out, f)
				break
			}
		}
		return out
	}
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].Kind != lex.Ident || (toks[i].Text != "json" && toks[i].Text != "send" && toks[i].Text != "end") {
			continue
		}
		if !toks[i+1].IsPunct("(") {
			continue
		}
		end := matching(toks, i+1)
		if end < 0 {
			end = min(len(toks), i+40)
		}
		for j := i + 2; j < end; j++ {
			if toks[j].Kind == lex.Ident && toks[j].Text == "stack" {
				if (j+1 < end && toks[j+1].IsPunct(":")) || (j > 0 && toks[j-1].IsPunct(".")) {
					loc := engine.Location{File: file, Line: toks[j].Line}
					f := makeFinding(RuleStackTraceToClient, engine.SeverityMedium, engine.CategorySecurity, loc,
						"Error stack trace is sent to the client in a response",
						"The response includes a stack field. Stack traces expose file paths, library versions and internal structure, which helps an attacker find more bugs.",
						"Log the full error on the server and send the client only a generic message and a correlation id.", "CWE-209")
					f.Subject = "stack"
					out = append(out, f)
					break
				}
			}
		}
	}
	return out
}

// --- Python debug mode -------------------------------------------------------------------------

func scanDebug(file string, toks []lex.Tok) []engine.Finding {
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].IsIdent("debug") && toks[i+1].IsPunct("=") && (toks[i+2].IsIdent("True") || toks[i+2].IsIdent("true")) {
			loc := engine.Location{File: file, Line: toks[i].Line}
			f := makeFinding(RuleDebugEnabled, engine.SeverityHigh, engine.CategorySecurity, loc,
				"Debug mode is enabled in production code (debug=True)",
				"Debug mode exposes tracebacks and, in Flask/Django debug servers, an interactive debugger that can run code on the server.",
				"Set debug=False (or read it from an environment variable that is off in production) and run behind a production server.", "CWE-489")
			f.Subject = "debug"
			return []engine.Finding{f}
		}
	}
	return nil
}

// --- TODO / FIXME comments ---------------------------------------------------------------------

var todoRe = regexp.MustCompile(`(?i)\b(TODO|FIXME|XXX|HACK)\b`)

func scanTODO(file, lang, src string) []engine.Finding {
	var out []engine.Finding
	for i, line := range strings.Split(src, "\n") {
		comment := commentText(line, lang)
		if comment == "" {
			continue
		}
		m := todoRe.FindStringSubmatch(comment)
		if m == nil {
			continue
		}
		loc := engine.Location{File: file, Line: i + 1}
		f := makeFinding(RuleTODOInProduction, engine.SeverityLow, engine.CategoryBug, loc,
			fmt.Sprintf("%s comment left in production code", strings.ToUpper(m[1])),
			"A TODO/FIXME marks unfinished work. On an auth, payment or data path it often means the feature is stubbed or a validation step was skipped.",
			"Finish the work or remove the comment before shipping; track the remaining task in the issue tracker instead.", "CWE-1078")
		f.Subject = strings.ToUpper(m[1])
		out = append(out, f)
	}
	return out
}

// commentText returns the comment part of one source line, ignoring comment markers inside simple
// quoted strings.
func commentText(line, lang string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' || (lang != "py" && c == '`') {
			quote = c
			continue
		}
		if lang == "py" && c == '#' {
			return line[i:]
		}
		if lang != "py" && c == '/' && i+1 < len(line) {
			if line[i+1] == '/' {
				return line[i:]
			}
			if line[i+1] == '*' {
				return line[i:]
			}
		}
	}
	trimmed := strings.TrimSpace(line)
	if lang != "py" && strings.HasPrefix(trimmed, "*") {
		return trimmed
	}
	return ""
}

// --- mock/stub data ----------------------------------------------------------------------------

var mockNameRe = regexp.MustCompile(`(?i)(mock|fake|dummy|stub)`)

func scanMockData(file, lang string, toks []lex.Tok) []engine.Finding {
	var out []engine.Finding
	seen := map[int]bool{}
	add := func(t lex.Tok) {
		if seen[t.Line] {
			return
		}
		seen[t.Line] = true
		loc := engine.Location{File: file, Line: t.Line}
		f := makeFinding(RuleMockDataInProduction, engine.SeverityLow, engine.CategoryBug, loc,
			fmt.Sprintf("Mock/stub data variable %s is present in production code", t.Text),
			"Code that returns mock data can ship to production by mistake and show fake records to real users.",
			"Remove the mock data or move it into a test file so production code cannot return it.", "CWE-1055")
		f.Subject = t.Text
		out = append(out, f)
	}
	if lang == "py" {
		for i := 0; i+1 < len(toks); i++ {
			if toks[i].Kind == lex.Ident && mockNameRe.MatchString(toks[i].Text) && toks[i+1].IsPunct("=") {
				add(toks[i])
			}
		}
		return out
	}
	for i := 0; i+2 < len(toks); i++ {
		if (toks[i].IsIdent("const") || toks[i].IsIdent("let") || toks[i].IsIdent("var")) &&
			toks[i+1].Kind == lex.Ident && mockNameRe.MatchString(toks[i+1].Text) && toks[i+2].IsPunct("=") {
			add(toks[i+1])
		}
	}
	return out
}

// --- token helpers -----------------------------------------------------------------------------

func matching(toks []lex.Tok, open int) int {
	if open < 0 || open >= len(toks) || toks[open].Kind != lex.Punct {
		return -1
	}
	var closeCh string
	switch toks[open].Text {
	case "(":
		closeCh = ")"
	case "{":
		closeCh = "}"
	case "[":
		closeCh = "]"
	default:
		return -1
	}
	openCh := toks[open].Text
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
