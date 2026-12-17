// Package web holds the built-in web security checks of `shipwise scan` for Node/Express and
// Python/Flask apps: missing security headers, permissive CORS, cookie flags and routes without
// authentication when their siblings have it. They read source files only (never run project
// code) and need no external tool.
//
// They are heuristics over tokens, not data-flow analysis: a finding says what the code shows, and
// the route-auth check is labelled as a heuristic in its own text.
package web

import (
	"context"
	"fmt"
	"maps"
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
const Tool = "web-security"

const (
	RuleHeaders         = "web/missing-security-headers"
	RuleCORSCredentials = "web/cors-wildcard-credentials"
	RuleCORSWildcard    = "web/cors-wildcard"
	RuleCookieFlags     = "web/cookie-flags"
	RuleRouteNoAuth     = "web/route-without-auth"
)

// Check is the web security scanner.
type Check struct{}

// New returns the web security check.
func New() *Check { return &Check{} }

func (*Check) Name() string { return Tool }

// Applies: only for a detected Express or Flask app. For any other stack these checks have
// nothing to look at, so they are not listed (as with Biome and Ruff), rather than counted as a
// check that did not run.
func (*Check) Applies(p engine.Project) bool {
	return slices.Contains(p.Frameworks, "express") || slices.Contains(p.Frameworks, "flask")
}

func (c *Check) Scan(ctx context.Context, p engine.Project) engine.Result {
	res := engine.Result{Tool: c.Name(), Categories: []engine.Category{engine.CategorySecurity}}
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
	var js, py []srcwalk.File
	for _, f := range walk.Files {
		if testPath(f.Rel) {
			continue
		}
		if srcwalk.Lang(f.Rel) == "js" {
			js = append(js, f)
		} else {
			py = append(py, f)
		}
	}
	var notes []string
	checked := 0
	if slices.Contains(p.Frameworks, "express") {
		if len(js) == 0 {
			notes = append(notes, "Express was detected but no JavaScript/TypeScript source file was found")
		} else {
			checked++
			res.Findings = append(res.Findings, analyzeExpress(js)...)
		}
	}
	if slices.Contains(p.Frameworks, "flask") {
		if len(py) == 0 {
			notes = append(notes, "Flask was detected but no Python source file was found")
		} else {
			checked++
			res.Findings = append(res.Findings, analyzeFlask(py)...)
		}
	}
	if checked == 0 {
		// Nothing could be analysed: that is "not checked", never a pass.
		res.Status, res.Reason = engine.StatusNotChecked, strings.Join(notes, "; ")
		return res
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i].Location, res.Findings[j].Location
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	res.Status = engine.StatusPass
	if len(res.Findings) > 0 {
		res.Status = engine.StatusFail
	}
	notes = append(notes, walk.Notes...)
	if len(notes) > 0 {
		res.Reason = "not analysed: " + strings.Join(notes, "; ")
	}
	return res
}

// testPath: test code configures nothing for production.
func testPath(rel string) bool {
	l := strings.ToLower(rel)
	for _, d := range strings.Split(filepath.ToSlash(filepath.Dir(l)), "/") {
		switch d {
		case "test", "tests", "__tests__", "e2e", "spec", "specs", "__mocks__":
			return true
		}
	}
	base := filepath.Base(l)
	return strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py") || base == "conftest.py"
}

// --- token helpers ---------------------------------------------------------------------------------

// maxBracketScan bounds one bracket match; real argument lists are far shorter. Without a bound,
// a file of unclosed brackets makes every call scan to the end of the file.
const maxBracketScan = 4000

// matching returns the index of the bracket closing toks[open], or -1 (unbalanced or too far).
func matching(toks []lex.Tok, open int) int {
	depth := 0
	for j := open; j < len(toks) && j < open+maxBracketScan; j++ {
		t := toks[j]
		if t.Kind != lex.Punct {
			continue
		}
		switch t.Text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return -1
}

// splitArgs splits the tokens between a call's parentheses on top-level commas.
func splitArgs(toks []lex.Tok) [][]lex.Tok {
	var out [][]lex.Tok
	depth, start := 0, 0
	for i, t := range toks {
		if t.Kind != lex.Punct {
			continue
		}
		switch t.Text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
		case ",":
			if depth == 0 {
				out = append(out, toks[start:i])
				start = i + 1
			}
		}
	}
	if start < len(toks) {
		out = append(out, toks[start:])
	}
	return out
}

// objectKeys reads the top-level keys of a JavaScript object literal ({ a: 1, "b": x, c }) as key →
// value tokens (empty for shorthand and spreads).
func objectKeys(obj []lex.Tok) map[string][]lex.Tok {
	keys := map[string][]lex.Tok{}
	if len(obj) < 2 || !obj[0].IsPunct("{") || !obj[len(obj)-1].IsPunct("}") {
		return keys
	}
	for _, entry := range splitArgs(obj[1 : len(obj)-1]) {
		if len(entry) == 0 {
			continue
		}
		k := entry[0]
		if k.Kind != lex.Ident && k.Kind != lex.Str {
			continue
		}
		if len(entry) >= 2 && entry[1].IsPunct(":") {
			keys[k.Text] = entry[2:]
		} else if len(entry) == 1 {
			keys[k.Text] = nil // shorthand: the value is a variable of the same name
		}
	}
	return keys
}

// isFalsy: a literal false / null / undefined / None / 0.
func isFalsy(v []lex.Tok) bool {
	if len(v) != 1 {
		return false
	}
	switch v[0].Text {
	case "false", "False", "null", "None", "undefined", "0":
		return v[0].Kind != lex.Str
	}
	return false
}

// isTrue: a literal true / True.
func isTrue(v []lex.Tok) bool {
	return len(v) == 1 && v[0].Kind == lex.Ident && (v[0].Text == "true" || v[0].Text == "True")
}

// --- routes ----------------------------------------------------------------------------------------

// publicPath: routes that are public by design.
var publicPath = regexp.MustCompile(`(?i)^/?((login|logout|signin|signout|sign-in|sign-out|register|signup|sign-up|forgot-password|reset-password|verify-email|callback|favicon\.ico|robots\.txt|docs|public|static|assets|health|healthz|healthcheck|ready|readyz|live|livez|ping|status|webhooks?|oauth|auth|sso)(/.*)?)?$`)

// authName matches names of authentication/authorization middleware and decorators.
var authName = regexp.MustCompile(`(?i)auth|jwt|passport|login|protect|guard|verify_?token|ensure_?logged|require_?(user|login|admin|role|permission)|is_?logged_?in|is_?admin|permission|rbac|acl|token_required|roles?_required|csrf`)

func finding(rule string, sev engine.Severity, loc engine.Location, title, risk, solution, cwe string) engine.Finding {
	return engine.Finding{
		ID: fmt.Sprintf("%s|%s|%s", Tool, rule, loc), Tool: Tool, RuleID: rule,
		Title: title, Risk: risk, Solution: solution, Severity: sev, Category: engine.CategorySecurity, Location: loc,
		CWE: []string{cwe},
	}
}

// corsFinding builds the CORS finding shared by both stacks; "" title means nothing to report.
func corsFinding(loc engine.Location, anyOrigin, credentials bool, how string) (engine.Finding, bool) {
	switch {
	case anyOrigin && credentials:
		return finding(RuleCORSCredentials, engine.SeverityHigh, loc,
			"CORS allows any origin together with credentials ("+how+")",
			"Any website the user visits can make authenticated requests to this API and read the answers: cookies and sessions are sent along and the responses are readable by the attacker's page.",
			"List the exact origins that may call the API (an allow-list), and only then enable credentials; never combine credentials with a wildcard or a reflected origin.", "CWE-942"), true
	case anyOrigin:
		return finding(RuleCORSWildcard, engine.SeverityLow, loc,
			"CORS allows any origin ("+how+")",
			"Any website can read this API's responses from a visitor's browser. Fine for a public, unauthenticated API; not for anything tied to a user.",
			"Restrict `origin` to the sites that need it, unless the API is deliberately public.", "CWE-942"), true
	}
	return engine.Finding{}, false
}

// cookieFinding builds the cookie-flag finding; missing lists the flags that are absent or off.
func cookieFinding(loc engine.Location, what string, missing []string) engine.Finding {
	return finding(RuleCookieFlags, engine.SeverityMedium, loc,
		fmt.Sprintf("%s is missing %s", what, strings.Join(missing, ", ")),
		"Without HttpOnly a script injected into the page can read the cookie; without Secure it is also sent over plain HTTP; without SameSite other sites can make the browser send it (CSRF). It matters most when the cookie holds a session or token.",
		"Set httpOnly, secure and sameSite ('lax' or 'strict') on every cookie that carries a session or token.", "CWE-1004")
}

// routeFinding builds the (heuristic) route-without-auth finding.
func routeFinding(loc engine.Location, method, path string, siblings []string, write bool) engine.Finding {
	sev := engine.SeverityLow
	if write {
		sev = engine.SeverityMedium
	}
	return finding(RuleRouteNoAuth, sev, loc,
		fmt.Sprintf("%s %s has no authentication, unlike its sibling routes (heuristic)", strings.ToUpper(method), path),
		"Other routes in this file are protected by "+strings.Join(siblings, ", ")+", this one is not. If it is meant to be public that is fine; if not, anyone can call it. (Heuristic: it compares routes in one file and cannot see authentication added elsewhere.)",
		"Add the same authentication to this route, or mark it public on purpose (for example by moving it to a public router).", "CWE-306")
}

func sortedKeys(m map[string]bool) []string { return slices.Sorted(maps.Keys(m)) }

func writeMethod(m string) bool {
	switch strings.ToLower(m) {
	case "post", "put", "patch", "delete", "all":
		return true
	}
	return false
}
