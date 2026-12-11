package web

import (
	"regexp"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/srcwalk"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// securityHeaders are the response headers whose manual setting counts as "headers handled".
var securityHeaders = map[string]bool{
	"x-content-type-options": true, "x-frame-options": true, "content-security-policy": true,
	"strict-transport-security": true, "referrer-policy": true, "permissions-policy": true,
	"cross-origin-opener-policy": true, "cross-origin-resource-policy": true,
}

// analyzeExpress checks the JavaScript/TypeScript sources of an Express app.
func analyzeExpress(files []srcwalk.File) []engine.Finding {
	var out []engine.Finding
	var appLoc *engine.Location // the first express() call: where the app is created
	helmet := false
	manual := map[string]bool{}

	for _, f := range files {
		toks := lex.JS(string(f.Data))
		fx := &expressFile{rel: f.Rel, toks: toks}
		fx.scan()
		out = append(out, fx.findings...)
		if fx.appLine > 0 && appLoc == nil {
			appLoc = &engine.Location{File: f.Rel, Line: fx.appLine}
		}
		helmet = helmet || fx.helmet
		for h := range fx.headers {
			manual[h] = true
		}
	}
	// Headers are an app-wide property: helmet anywhere, or at least two security headers set by
	// hand, counts. Reported once, where the app is created.
	if appLoc != nil && !helmet && len(manual) < 2 {
		out = append(out, finding(RuleHeaders, engine.SeverityMedium, *appLoc,
			"No security headers middleware (helmet) found",
			"Without headers such as Content-Security-Policy, X-Content-Type-Options and Strict-Transport-Security the browser applies no protection against clickjacking, MIME sniffing and downgrade attacks, and Express announces itself with X-Powered-By.",
			"Install helmet and add `app.use(helmet())` before the routes (and `app.disable('x-powered-by')` if you do not use helmet).", "CWE-693"))
	}
	return out
}

type expressFile struct {
	rel      string
	toks     []lex.Tok
	findings []engine.Finding
	appLine  int
	helmet   bool
	headers  map[string]bool
}

type routeRef struct {
	obj, method, path string
	line              int
	protected         bool
	via               []string // auth middleware names on the route
}

type useRef struct {
	obj, prefix string
	line        int
	names       []string
}

func (fx *expressFile) loc(line int) engine.Location {
	return engine.Location{File: fx.rel, Line: line}
}

func (fx *expressFile) scan() {
	fx.headers = map[string]bool{}
	toks := fx.toks
	var routes []routeRef
	var uses []useRef

	var corsOrigin, corsCredentials int // lines of manually set Access-Control-Allow-* headers
	for i, t := range toks {
		switch t.Kind {
		case lex.Str:
			l := strings.ToLower(t.Text)
			if t.Text == "helmet" {
				fx.helmet = true
			}
			if securityHeaders[l] {
				fx.headers[l] = true
			}
			if l == "access-control-allow-origin" && i+2 < len(toks) && toks[i+1].IsPunct(",") && toks[i+2].Kind == lex.Str && toks[i+2].Text == "*" {
				corsOrigin = t.Line
			}
			if l == "access-control-allow-credentials" && i+2 < len(toks) && toks[i+1].IsPunct(",") && strings.EqualFold(toks[i+2].Text, "true") {
				corsCredentials = t.Line
			}
		case lex.Ident:
			if !(i+1 < len(toks) && toks[i+1].IsPunct("(")) {
				continue
			}
			prevDot := i > 0 && toks[i-1].IsPunct(".")
			end := matching(toks, i+1)
			switch {
			case t.Text == "express" && !prevDot && fx.appLine == 0 && end == i+2:
				fx.appLine = t.Line // express() with no arguments
			case t.Text == "helmet" && !prevDot:
				fx.helmet = true
			case t.Text == "cors" && !prevDot && end > 0:
				fx.cors(i, end)
			case t.Text == "cookie" && prevDot && end > 0:
				fx.resCookie(i, end)
			case (t.Text == "session" || t.Text == "cookieSession") && !prevDot && end > 0:
				fx.sessionOptions(i, end)
			case t.Text == "use" && prevDot && i >= 2 && end > 0:
				if u, ok := fx.useRef(i, end); ok {
					uses = append(uses, u)
				}
			case isHTTPMethod(t.Text) && prevDot && i >= 2 && end > 0:
				if r, ok := fx.routeRef(i, end); ok {
					routes = append(routes, r)
				}
			}
		}
	}
	if corsOrigin > 0 {
		if f, ok := corsFinding(fx.loc(corsOrigin), true, corsCredentials > 0, "Access-Control-Allow-Origin: *"); ok {
			fx.findings = append(fx.findings, f)
		}
	}
	fx.routeFindings(routes, uses)
}

func isHTTPMethod(s string) bool {
	switch s {
	case "get", "post", "put", "patch", "delete", "all":
		return true
	}
	return false
}

// cors judges cors(...) from the cors package: its default is any origin.
func (fx *expressFile) cors(i, end int) {
	args := splitArgs(fx.toks[i+2 : end])
	anyOrigin, credentials := false, false
	how := ""
	switch {
	case len(args) == 0:
		anyOrigin, how = true, "cors() with its default: any origin"
	case len(args[0]) > 0 && args[0][0].IsPunct("{"):
		keys := objectKeys(args[0])
		origin, has := keys["origin"]
		switch {
		case !has:
			anyOrigin, how = true, "cors({…}) without origin: any origin"
		case len(origin) == 1 && origin[0].Kind == lex.Str && origin[0].Text == "*":
			anyOrigin, how = true, "origin: '*'"
		case isTrue(origin):
			anyOrigin, how = true, "origin: true reflects any origin"
		}
		credentials = isTrue(keys["credentials"])
	default:
		return // options built elsewhere: not judged
	}
	if f, ok := corsFinding(fx.loc(fx.toks[i].Line), anyOrigin, credentials, how); ok {
		fx.findings = append(fx.findings, f)
	}
}

// resCookie judges res.cookie(name, value, options).
func (fx *expressFile) resCookie(i, end int) {
	args := splitArgs(fx.toks[i+2 : end])
	if len(args) < 2 {
		return
	}
	var keys map[string][]lex.Tok
	switch {
	case len(args) == 2:
		keys = map[string][]lex.Tok{}
	case len(args[2]) > 0 && args[2][0].IsPunct("{"):
		keys = objectKeys(args[2])
	default:
		return // options built elsewhere
	}
	if missing := missingFlags(keys, []string{"httpOnly", "secure", "sameSite"}); len(missing) > 0 {
		fx.findings = append(fx.findings, cookieFinding(fx.loc(fx.toks[i].Line), "res.cookie()", missing))
	}
}

// sessionOptions judges express-session / cookie-session options. HttpOnly is on by default in
// both, so only an explicit off counts; Secure and SameSite are off by default.
func (fx *expressFile) sessionOptions(i, end int) {
	args := splitArgs(fx.toks[i+2 : end])
	if len(args) == 0 || len(args[0]) == 0 || !args[0][0].IsPunct("{") {
		return
	}
	keys := objectKeys(args[0])
	name := fx.toks[i].Text
	if name == "session" { // express-session: flags live under `cookie`
		c, has := keys["cookie"]
		switch {
		case !has:
			keys = map[string][]lex.Tok{}
		case len(c) > 0 && c[0].IsPunct("{"):
			keys = objectKeys(c)
		default:
			return
		}
	}
	missing := missingFlags(keys, []string{"secure", "sameSite"})
	if v, has := keys["httpOnly"]; has && isFalsy(v) {
		missing = append([]string{"httpOnly"}, missing...)
	}
	if len(missing) > 0 {
		fx.findings = append(fx.findings, cookieFinding(fx.loc(fx.toks[i].Line), name+"() session cookie", missing))
	}
}

// missingFlags: flags absent from keys, switched off, or (sameSite) set to "none".
func missingFlags(keys map[string][]lex.Tok, want []string) []string {
	var missing []string
	for _, w := range want {
		v, has := keys[w]
		off := !has || isFalsy(v)
		if w == "sameSite" && len(v) == 1 && v[0].Kind == lex.Str && strings.EqualFold(v[0].Text, "none") {
			off = true
		}
		if off {
			missing = append(missing, w)
		}
	}
	return missing
}

// useRef reads app.use([path,] middleware...) when one of the middleware names looks like auth.
func (fx *expressFile) useRef(i, end int) (useRef, bool) {
	args := splitArgs(fx.toks[i+2 : end])
	u := useRef{obj: fx.toks[i-2].Text, line: fx.toks[i].Line}
	for n, a := range args {
		if n == 0 && len(a) == 1 && a[0].Kind == lex.Str {
			u.prefix = a[0].Text
			continue
		}
		u.names = append(u.names, authNames(a)...)
	}
	return u, len(u.names) > 0
}

// routeRef reads app.get("/path", middleware..., handler).
func (fx *expressFile) routeRef(i, end int) (routeRef, bool) {
	args := splitArgs(fx.toks[i+2 : end])
	if len(args) < 2 || len(args[0]) != 1 || args[0][0].Kind != lex.Str || !strings.HasPrefix(args[0][0].Text, "/") {
		return routeRef{}, false // not a route registration (map.get("key"), axios.get(url), …)
	}
	if h := args[len(args)-1]; len(h) == 1 && h[0].Kind != lex.Ident {
		return routeRef{}, false // a literal is not a handler: map.get("/k", 1)
	}
	if fx.toks[i-2].Kind != lex.Ident || !routerName.MatchString(fx.toks[i-2].Text) {
		return routeRef{}, false // cache.get("/x", y): only router-like receivers register routes
	}
	r := routeRef{obj: fx.toks[i-2].Text, method: fx.toks[i].Text, path: args[0][0].Text, line: fx.toks[i].Line}
	for _, a := range args[1 : len(args)-1] { // everything between the path and the final handler
		r.via = append(r.via, authNames(a)...)
	}
	r.protected = len(r.via) > 0
	return r, true
}

// authNames returns the identifiers in one argument that look like authentication.
func authNames(arg []lex.Tok) []string {
	var out []string
	for _, t := range arg {
		if t.Kind == lex.Ident && authName.MatchString(t.Text) {
			out = append(out, t.Text)
		}
	}
	return out
}

// routerName: receivers that plausibly are an Express app or router.
var routerName = regexp.MustCompile(`(?i)^(app|server|api|routes?|router|[a-z0-9_]*(app|router|routes?|api))$`)

var apiPrefix = regexp.MustCompile(`^/(api|v[0-9]+)(/|$)`)

// publicRoute: login, health, static and similar routes need no authentication.
func publicRoute(path string) bool {
	p := path
	for apiPrefix.MatchString(p) {
		p = apiPrefix.ReplaceAllString(p, "/")
	}
	return publicPath.MatchString(p)
}

// routeFindings: in a file where at least one route is protected, report the non-public routes
// that are not (a route is also protected by an earlier app.use(auth) on the same router).
func (fx *expressFile) routeFindings(routes []routeRef, uses []useRef) {
	byUse := func(r routeRef) bool {
		for _, u := range uses {
			if u.obj == r.obj && u.line <= r.line && strings.HasPrefix(r.path, u.prefix) {
				return true
			}
		}
		return false
	}
	siblings := map[string]bool{}
	for _, r := range routes {
		for _, n := range r.via {
			siblings[n] = true
		}
	}
	for _, u := range uses {
		for _, n := range u.names {
			siblings[n] = true
		}
	}
	if len(siblings) == 0 {
		return // no route in this file is protected: nothing to compare against
	}
	names := sortedKeys(siblings)
	for _, r := range routes {
		if r.protected || byUse(r) || publicRoute(r.path) {
			continue
		}
		fx.findings = append(fx.findings, routeFinding(fx.loc(r.line), r.method, r.path, names, writeMethod(r.method)))
	}
}
