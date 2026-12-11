package web

import (
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/srcwalk"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// analyzeFlask checks the Python sources of a Flask app.
func analyzeFlask(files []srcwalk.File) []engine.Finding {
	var out []engine.Finding
	var appLoc *engine.Location // the first Flask(...) call
	talisman := false
	manual := map[string]bool{}
	var all []fileToks
	for _, f := range files {
		all = append(all, fileToks{rel: f.Rel, toks: lex.Py(string(f.Data))})
	}
	for _, ft := range all {
		fx := &flaskFile{fileToks: ft, headers: map[string]bool{}}
		fx.scan()
		out = append(out, fx.findings...)
		if fx.appLine > 0 && appLoc == nil {
			appLoc = &engine.Location{File: ft.rel, Line: fx.appLine}
		}
		talisman = talisman || fx.talisman
		for h := range fx.headers {
			manual[h] = true
		}
	}
	if appLoc != nil && !talisman && len(manual) < 2 {
		out = append(out, finding(RuleHeaders, engine.SeverityMedium, *appLoc,
			"No security headers middleware (flask-talisman) found",
			"Without headers such as Content-Security-Policy, X-Content-Type-Options and Strict-Transport-Security the browser applies no protection against clickjacking, MIME sniffing and downgrade attacks.",
			"Install flask-talisman and call `Talisman(app)`, or set the headers in an `@app.after_request` hook.", "CWE-693"))
	}
	out = append(out, flaskSessionConfig(all, appLoc)...)
	return out
}

type fileToks struct {
	rel  string
	toks []lex.Tok
}

type flaskFile struct {
	fileToks
	findings []engine.Finding
	appLine  int
	talisman bool
	headers  map[string]bool
}

func (fx *flaskFile) loc(line int) engine.Location { return engine.Location{File: fx.rel, Line: line} }

func (fx *flaskFile) scan() {
	toks := fx.toks
	var corsOrigin, corsCredentials int
	for i, t := range toks {
		switch t.Kind {
		case lex.Str:
			l := strings.ToLower(t.Text)
			if securityHeaders[l] {
				fx.headers[l] = true
			}
			if l == "flask_talisman" {
				fx.talisman = true
			}
			if l == "access-control-allow-origin" && manualValue(toks, i, "*") {
				corsOrigin = t.Line
			}
			if l == "access-control-allow-credentials" && manualValue(toks, i, "true") {
				corsCredentials = t.Line
			}
		case lex.Ident:
			if t.Text == "flask_talisman" || t.Text == "Talisman" {
				fx.talisman = true
			}
			call := i+1 < len(toks) && toks[i+1].IsPunct("(")
			prevDot := i > 0 && toks[i-1].IsPunct(".")
			switch {
			case t.Text == "Flask" && call && !prevDot && fx.appLine == 0:
				fx.appLine = t.Line
			case t.Text == "CORS" && call && !prevDot:
				fx.cors(i)
			case t.Text == "cross_origin" && i > 0 && toks[i-1].IsPunct("@"):
				if call {
					fx.cors(i)
				} else if f, ok := corsFinding(fx.loc(t.Line), true, false, "@cross_origin without options: any origin"); ok {
					fx.findings = append(fx.findings, f)
				}
			case t.Text == "set_cookie" && call && prevDot:
				fx.setCookie(i)
			}
		}
	}
	if corsOrigin > 0 {
		if f, ok := corsFinding(fx.loc(corsOrigin), true, corsCredentials > 0, "Access-Control-Allow-Origin: *"); ok {
			fx.findings = append(fx.findings, f)
		}
	}
	fx.routes()
}

// manualValue: `"Header", "value"` or `["Header"] = "value"` after the header-name string at i.
func manualValue(toks []lex.Tok, i int, want string) bool {
	switch {
	case i+2 < len(toks) && toks[i+1].IsPunct(",") && toks[i+2].Kind == lex.Str:
		return strings.EqualFold(toks[i+2].Text, want)
	case i+3 < len(toks) && toks[i+1].IsPunct("]") && toks[i+2].IsPunct("=") && toks[i+3].Kind == lex.Str:
		return strings.EqualFold(toks[i+3].Text, want)
	}
	return false
}

// kwargs reads the keyword arguments of the call whose "(" is at toks[open]; positional counts the
// arguments that are not keywords.
func kwargs(toks []lex.Tok, open int) (kw map[string][]lex.Tok, positional int, end int) {
	end = matching(toks, open)
	if end < 0 {
		return nil, 0, -1
	}
	kw = map[string][]lex.Tok{}
	for _, a := range splitArgs(toks[open+1 : end]) {
		if len(a) >= 2 && a[0].Kind == lex.Ident && a[1].IsPunct("=") && !(len(a) > 2 && a[2].IsPunct("=")) {
			kw[a[0].Text] = a[2:]
		} else if len(a) > 0 {
			positional++
		}
	}
	return kw, positional, end
}

// cors judges CORS(app, ...) from flask-cors and @cross_origin(...): the default is any origin.
func (fx *flaskFile) cors(i int) {
	open := i + 1
	end := matching(fx.toks, open)
	if end < 0 {
		return
	}
	span := fx.toks[open+1 : end]
	anyOrigin, how := true, "default: any origin"
	credentials := false
	for j, t := range span {
		switch {
		case (t.Kind == lex.Ident && t.Text == "origins" && j+1 < len(span) && span[j+1].IsPunct("=")) ||
			(t.Kind == lex.Str && t.Text == "origins" && j+1 < len(span) && span[j+1].IsPunct(":")):
			anyOrigin, how = originsAreWild(span, j+2), "origins set"
			if anyOrigin {
				how = `origins="*"`
			}
		case t.Kind == lex.Ident && t.Text == "supports_credentials" && j+2 < len(span) && span[j+1].IsPunct("=") && isTrue(span[j+2:j+3]):
			credentials = true
		case t.Kind == lex.Str && t.Text == "supports_credentials" && j+2 < len(span) && span[j+1].IsPunct(":") && isTrue(span[j+2:j+3]):
			credentials = true
		}
	}
	if f, ok := corsFinding(fx.loc(fx.toks[i].Line), anyOrigin, credentials, how); ok {
		fx.findings = append(fx.findings, f)
	}
}

// originsAreWild: the value after `origins=` is "*" or a list holding "*".
func originsAreWild(span []lex.Tok, j int) bool {
	if j >= len(span) {
		return false
	}
	if span[j].Kind == lex.Str {
		return span[j].Text == "*"
	}
	if span[j].IsPunct("[") {
		if end := matching(span, j); end > 0 {
			for _, t := range span[j+1 : end] {
				if t.Kind == lex.Str && t.Text == "*" {
					return true
				}
			}
		}
	}
	return false
}

// setCookie judges response.set_cookie(key, value, ..., secure=, httponly=, samesite=).
func (fx *flaskFile) setCookie(i int) {
	kw, positional, end := kwargs(fx.toks, i+1)
	if end < 0 || positional > 2 {
		return // unbalanced, or options passed positionally: not judged
	}
	var missing []string
	if !isTrue(kw["httponly"]) {
		missing = append(missing, "httponly")
	}
	if !isTrue(kw["secure"]) {
		missing = append(missing, "secure")
	}
	if s, has := kw["samesite"]; !has || isFalsy(s) || (len(s) == 1 && s[0].Kind == lex.Str && strings.EqualFold(s[0].Text, "none")) {
		missing = append(missing, "samesite")
	}
	if len(missing) > 0 {
		fx.findings = append(fx.findings, cookieFinding(fx.loc(fx.toks[i].Line), "set_cookie()", missing))
	}
}

// --- session cookie configuration ---------------------------------------------------------------------

// flaskSessionConfig: when the app uses the session, its cookie must be Secure and have SameSite
// (Flask defaults: HttpOnly on, Secure off, SameSite unset). Configuration is read from anywhere
// in the project: app.config[...] = …, app.config.update(KEY=…), dicts and config classes.
func flaskSessionConfig(all []fileToks, appLoc *engine.Location) []engine.Finding {
	var useLoc *engine.Location
	for _, ft := range all {
		for i, t := range ft.toks {
			if t.IsIdent("session") && i+1 < len(ft.toks) && (ft.toks[i+1].IsPunct("[") || ft.toks[i+1].IsPunct(".")) && !(i > 0 && ft.toks[i-1].IsPunct(".")) {
				useLoc = &engine.Location{File: ft.rel, Line: t.Line}
				break
			}
		}
		if useLoc != nil {
			break
		}
	}
	if useLoc == nil {
		return nil // the app does not use Flask sessions
	}
	setting := func(key string) (val []lex.Tok, loc *engine.Location, found bool) {
		for _, ft := range all {
			toks := ft.toks
			for i, t := range toks {
				var v int // index of the first value token
				switch {
				case t.Kind == lex.Str && t.Text == key && i+2 < len(toks) && toks[i+1].IsPunct("]") && toks[i+2].IsPunct("="):
					v = i + 3
				case t.Kind == lex.Str && t.Text == key && i+1 < len(toks) && toks[i+1].IsPunct(":"):
					v = i + 2
				case t.Kind == lex.Ident && t.Text == key && i+1 < len(toks) && toks[i+1].IsPunct("=") && !(i+2 < len(toks) && toks[i+2].IsPunct("=")):
					v = i + 2
				default:
					continue
				}
				var value []lex.Tok
				for k := v; k < len(toks) && toks[k].Line == t.Line && !toks[k].IsPunct(",") && !toks[k].IsPunct("}") && !toks[k].IsPunct(")"); k++ {
					value = append(value, toks[k])
				}
				return value, &engine.Location{File: ft.rel, Line: t.Line}, true
			}
		}
		return nil, nil, false
	}
	var missing []string
	var explicit *engine.Location // the first setting that is switched off on purpose
	note := func(loc *engine.Location) {
		if explicit == nil {
			explicit = loc
		}
	}
	if v, loc, ok := setting("SESSION_COOKIE_SECURE"); !ok || isFalsy(v) {
		missing = append(missing, "SESSION_COOKIE_SECURE=True")
		if ok {
			note(loc)
		}
	}
	if v, loc, ok := setting("SESSION_COOKIE_SAMESITE"); !ok || isFalsy(v) || (len(v) == 1 && v[0].Kind == lex.Str && strings.EqualFold(v[0].Text, "none")) {
		missing = append(missing, "SESSION_COOKIE_SAMESITE='Lax'")
		if ok {
			note(loc)
		}
	}
	if v, loc, ok := setting("SESSION_COOKIE_HTTPONLY"); ok && isFalsy(v) {
		missing = append(missing, "SESSION_COOKIE_HTTPONLY=True")
		note(loc)
	}
	if len(missing) == 0 {
		return nil
	}
	// Reported at the setting that is off, otherwise where the app is created (that is where the
	// configuration belongs), otherwise where the session is used.
	at := useLoc
	if appLoc != nil {
		at = appLoc
	}
	if explicit != nil {
		at = explicit
	}
	return []engine.Finding{cookieFinding(*at, "The Flask session cookie", missing)}
}

// --- routes -----------------------------------------------------------------------------------------

type flaskRoute struct {
	line      int
	path      string
	method    string
	protected bool
	via       []string
}

// routes: decorators are read into (route, auth decorators) per function. A before_request hook in
// the file is taken as a global guard and switches the comparison off.
func (fx *flaskFile) routes() {
	toks := fx.toks
	type deco struct {
		chain string
		args  []lex.Tok
		line  int
	}
	var pending []deco
	var routes []flaskRoute
	guarded := false
	siblings := map[string]bool{}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.IsPunct("@") && (i == 0 || toks[i-1].Line < t.Line) {
			j := i + 1
			var parts []string
			for j < len(toks) && toks[j].Line == t.Line && (toks[j].Kind == lex.Ident || toks[j].IsPunct(".")) {
				if toks[j].Kind == lex.Ident {
					parts = append(parts, toks[j].Text)
				}
				j++
			}
			d := deco{chain: strings.Join(parts, "."), line: t.Line}
			if j < len(toks) && toks[j].IsPunct("(") {
				if end := matching(toks, j); end > 0 {
					d.args = toks[j+1 : end]
					j = end + 1
				}
			}
			pending = append(pending, d)
			i = j - 1
			continue
		}
		if t.IsIdent("def") || t.IsIdent("class") {
			if len(pending) > 0 {
				var route *flaskRoute
				var via []string
				for _, d := range pending {
					last := d.chain[strings.LastIndex(d.chain, ".")+1:]
					switch {
					case last == "before_request" || last == "before_app_request":
						guarded = true
					case isFlaskRoute(last) && len(d.args) > 0 && d.args[0].Kind == lex.Str && strings.HasPrefix(d.args[0].Text, "/"):
						route = &flaskRoute{line: d.line, path: d.args[0].Text, method: routeMethod(last, d.args)}
					case authName.MatchString(d.chain):
						via = append(via, d.chain)
					}
				}
				if route != nil {
					route.via, route.protected = via, len(via) > 0
					for _, v := range via {
						siblings[v] = true
					}
					routes = append(routes, *route)
				}
			}
			pending = pending[:0]
		}
	}
	if guarded || len(siblings) == 0 {
		return
	}
	names := sortedKeys(siblings)
	for _, r := range routes {
		if r.protected || publicRoute(r.path) {
			continue
		}
		fx.findings = append(fx.findings, routeFinding(fx.loc(r.line), r.method, r.path, names, writeMethod(r.method)))
	}
}

func isFlaskRoute(last string) bool {
	switch last {
	case "route", "get", "post", "put", "patch", "delete":
		return true
	}
	return false
}

// routeMethod: the HTTP verb of a route decorator (`methods=["POST"]` for .route, GET by default).
func routeMethod(last string, args []lex.Tok) string {
	if last != "route" {
		return last
	}
	for i, t := range args {
		if t.IsIdent("methods") && i+2 < len(args) && args[i+1].IsPunct("=") && args[i+2].IsPunct("[") {
			for _, m := range args[i+3:] {
				if m.Kind == lex.Str {
					if writeMethod(m.Text) {
						return m.Text
					}
				}
				if m.IsPunct("]") {
					break
				}
			}
		}
	}
	return "get"
}
