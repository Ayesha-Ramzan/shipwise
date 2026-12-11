package web

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func scan(t *testing.T, files map[string]string, fws ...string) engine.Result {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return New().Scan(context.Background(), engine.Project{Root: dir, Frameworks: fws})
}

// got lists "rule@file:line" for every finding, sorted.
func got(res engine.Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.RuleID+"@"+f.Location.String())
	}
	slices.Sort(out)
	return out
}

func rules(res engine.Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.RuleID)
	}
	slices.Sort(out)
	return out
}

const helmetApp = "const express = require('express');\nconst helmet = require('helmet');\nconst app = express();\napp.use(helmet());\n"

func TestExpress(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []string // rule@app.js:line
	}{
		{"clean with helmet", helmetApp, nil},
		{"no helmet", "const app = express();\napp.get('/', h);\n", []string{RuleHeaders + "@app.js:1"}},
		{"headers set by hand", "const app = express();\napp.use((q, r, n) => { r.setHeader('X-Content-Type-Options', 'nosniff'); r.setHeader('Content-Security-Policy', \"default-src 'self'\"); n(); });\n", nil},
		{"one hand-set header is not enough", "const app = express();\napp.use((q, r, n) => { r.setHeader('X-Frame-Options', 'DENY'); n(); });\n", []string{RuleHeaders + "@app.js:1"}},
		{"helmet in a comment does not count", "// app.use(helmet())\nconst app = express();\n", []string{RuleHeaders + "@app.js:2"}},
		{"a file without an express app has no headers finding", "module.exports = { a: 1 };\n", nil},
		// CORS
		{"cors default", helmetApp + "app.use(cors());\n", []string{RuleCORSWildcard + "@app.js:5"}},
		{"cors wildcard with credentials", helmetApp + "app.use(cors({ origin: '*', credentials: true }));\n", []string{RuleCORSCredentials + "@app.js:5"}},
		{"cors reflect origin with credentials", helmetApp + "app.use(cors({ origin: true, credentials: true }));\n", []string{RuleCORSCredentials + "@app.js:5"}},
		{"cors credentials without origin option", helmetApp + "app.use(cors({ credentials: true }));\n", []string{RuleCORSCredentials + "@app.js:5"}},
		{"cors allow-list", helmetApp + "app.use(cors({ origin: ['https://a.example'], credentials: true }));\n", nil},
		{"cors single origin string", helmetApp + "app.use(cors({ origin: 'https://a.example' }));\n", nil},
		{"cors options built elsewhere are not judged", helmetApp + "app.use(cors(opts));\n", nil},
		{"cors header by hand", helmetApp + "app.use((q, r, n) => { r.header('Access-Control-Allow-Origin', '*'); r.header('Access-Control-Allow-Credentials', 'true'); n(); });\n", []string{RuleCORSCredentials + "@app.js:5"}},
		{"cors header by hand, no credentials", helmetApp + "app.use((q, r, n) => { r.header('Access-Control-Allow-Origin', '*'); n(); });\n", []string{RuleCORSWildcard + "@app.js:5"}},
		// Cookies
		{"res.cookie without options", helmetApp + "app.get('/', (q, r) => { r.cookie('sid', v); });\n", []string{RuleCookieFlags + "@app.js:5"}},
		{"res.cookie with all flags", helmetApp + "app.get('/', (q, r) => { r.cookie('sid', v, { httpOnly: true, secure: true, sameSite: 'lax' }); });\n", nil},
		{"res.cookie missing sameSite", helmetApp + "app.get('/', (q, r) => { r.cookie('sid', v, { httpOnly: true, secure: true }); });\n", []string{RuleCookieFlags + "@app.js:5"}},
		{"res.cookie sameSite none", helmetApp + "app.get('/', (q, r) => { r.cookie('sid', v, { httpOnly: true, secure: true, sameSite: 'none' }); });\n", []string{RuleCookieFlags + "@app.js:5"}},
		{"res.cookie httpOnly false", helmetApp + "app.get('/', (q, r) => { r.cookie('sid', v, { httpOnly: false, secure: true, sameSite: 'strict' }); });\n", []string{RuleCookieFlags + "@app.js:5"}},
		{"res.cookie options built elsewhere", helmetApp + "app.get('/', (q, r) => { r.cookie('sid', v, opts); });\n", nil},
		{"res.cookie options shorthand is not judged missing", helmetApp + "app.get('/', (q, r) => { r.cookie('sid', v, { httpOnly, secure, sameSite }); });\n", nil},
		{"session without cookie options", helmetApp + "app.use(session({ secret: s }));\n", []string{RuleCookieFlags + "@app.js:5"}},
		{"session with a secure cookie", helmetApp + "app.use(session({ secret: s, cookie: { secure: true, sameSite: 'lax' } }));\n", nil},
		{"session httpOnly false", helmetApp + "app.use(session({ secret: s, cookie: { secure: true, sameSite: 'lax', httpOnly: false } }));\n", []string{RuleCookieFlags + "@app.js:5"}},
		{"cookie-session", helmetApp + "app.use(cookieSession({ name: 'x', keys: k }));\n", []string{RuleCookieFlags + "@app.js:5"}},
		// Routes
		{"sibling auth, one route unprotected", helmetApp + "app.get('/items', requireAuth, list);\napp.post('/items', requireAuth, create);\napp.delete('/items/:id', remove);\n", []string{RuleRouteNoAuth + "@app.js:7"}},
		{"all routes protected", helmetApp + "app.get('/a', authenticate, a);\napp.get('/b', authenticate, b);\n", nil},
		{"no route protected: nothing to compare", helmetApp + "app.get('/a', a);\napp.get('/b', b);\n", nil},
		{"public routes are skipped", helmetApp + "app.get('/items', requireAuth, list);\napp.post('/login', login);\napp.get('/api/v1/health', ok);\napp.get('/', home);\napp.post('/auth/register', reg);\n", nil},
		{"app.use(auth) protects later routes only", helmetApp + "app.get('/open', open2);\napp.use(requireAuth);\napp.get('/closed', closed);\n", []string{RuleRouteNoAuth + "@app.js:5"}},
		{"app.use(prefix, auth) covers its prefix", helmetApp + "app.use('/admin', requireAuth);\napp.get('/admin/users', u);\napp.get('/other', o);\n", []string{RuleRouteNoAuth + "@app.js:7"}},
		{"router with its own guard", helmetApp + "router.use(verifyToken);\nrouter.get('/a', a);\nrouter.get('/b', b);\nrouter.get('/health', h);\n", nil},
		{"jwt and passport names", helmetApp + "app.get('/a', passport.authenticate('jwt'), a);\napp.get('/b', jwtCheck, b);\napp.get('/c', c);\n", []string{RuleRouteNoAuth + "@app.js:7"}},
		{"map.get and axios.get are not routes", helmetApp + "app.get('/a', requireAuth, a);\nconst v = cache.get('key');\naxios.get('/x');\nconst w = map.get('/y', 1);\n", nil},
		{"array of middleware", helmetApp + "app.get('/a', [requireAuth, other], a);\napp.get('/b', b);\n", []string{RuleRouteNoAuth + "@app.js:6"}},
		{"handler named like auth is not middleware", helmetApp + "app.get('/a', requireAuth, a);\napp.get('/b', authStatus);\n", []string{RuleRouteNoAuth + "@app.js:6"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scan(t, map[string]string{"app.js": tc.src}, "express")
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if g := got(res); !slices.Equal(g, want) {
				t.Fatalf("findings = %v, want %v", g, want)
			}
			wantStatus := engine.StatusPass
			if len(want) > 0 {
				wantStatus = engine.StatusFail
			}
			if res.Status != wantStatus {
				t.Fatalf("status = %s, want %s", res.Status, wantStatus)
			}
		})
	}
}

func TestExpressHeadersAcrossFiles(t *testing.T) {
	res := scan(t, map[string]string{
		"server.js":     "const app = express();\nrequire('./security')(app);\n",
		"security.js":   "const helmet = require('helmet');\nmodule.exports = (app) => app.use(helmet());\n",
		"routes/api.js": "module.exports = router;\n",
	}, "express")
	if len(res.Findings) != 0 || res.Status != engine.StatusPass {
		t.Fatalf("helmet in another file must count: %v", got(res))
	}
}

func TestFlask(t *testing.T) {
	const app = "from flask import Flask, session\napp = Flask(__name__)\n"
	const talisman = "from flask_talisman import Talisman\nTalisman(app)\n"
	cases := []struct {
		name string
		src  string
		want []string
	}{
		{"clean", "from flask import Flask\nfrom flask_talisman import Talisman\napp = Flask(__name__)\nTalisman(app)\n", nil},
		{"no talisman", "from flask import Flask\napp = Flask(__name__)\n", []string{RuleHeaders + "@app.py:2"}},
		{"headers in after_request", "app = Flask(__name__)\n@app.after_request\ndef h(r):\n    r.headers['X-Content-Type-Options'] = 'nosniff'\n    r.headers['X-Frame-Options'] = 'DENY'\n    return r\n", nil},
		// CORS
		{"CORS default", app + talisman + "CORS(app)\n", []string{RuleCORSWildcard + "@app.py:5"}},
		{"CORS wildcard with credentials", app + talisman + "CORS(app, origins='*', supports_credentials=True)\n", []string{RuleCORSCredentials + "@app.py:5"}},
		{"CORS default with credentials", app + talisman + "CORS(app, supports_credentials=True)\n", []string{RuleCORSCredentials + "@app.py:5"}},
		{"CORS list with wildcard", app + talisman + "CORS(app, origins=['*'], supports_credentials=True)\n", []string{RuleCORSCredentials + "@app.py:5"}},
		{"CORS allow-list", app + talisman + "CORS(app, origins=['https://a.example'], supports_credentials=True)\n", nil},
		{"CORS resources dict", app + talisman + "CORS(app, resources={r'/api/*': {'origins': 'https://a.example'}})\n", nil},
		{"cross_origin decorator", app + talisman + "@cross_origin()\ndef f():\n    pass\n", []string{RuleCORSWildcard + "@app.py:5"}},
		{"cross_origin bare", app + talisman + "@cross_origin\ndef f():\n    pass\n", []string{RuleCORSWildcard + "@app.py:5"}},
		// Cookies
		{"set_cookie without flags", app + talisman + "def f(r):\n    r.set_cookie('sid', v)\n", []string{RuleCookieFlags + "@app.py:6"}},
		{"set_cookie with all flags", app + talisman + "def f(r):\n    r.set_cookie('sid', v, httponly=True, secure=True, samesite='Lax')\n", nil},
		{"set_cookie missing secure", app + talisman + "def f(r):\n    r.set_cookie('sid', v, httponly=True, samesite='Lax')\n", []string{RuleCookieFlags + "@app.py:6"}},
		{"set_cookie samesite None", app + talisman + "def f(r):\n    r.set_cookie('sid', v, httponly=True, secure=True, samesite='None')\n", []string{RuleCookieFlags + "@app.py:6"}},
		{"set_cookie with positional options is not judged", app + talisman + "def f(r):\n    r.set_cookie('sid', v, 3600, 0, '/')\n", nil},
		// Session configuration
		{"session used, no cookie config", app + talisman + "def f():\n    session['u'] = 1\n", []string{RuleCookieFlags + "@app.py:2"}},
		{"session used, configured", app + talisman + "app.config['SESSION_COOKIE_SECURE'] = True\napp.config['SESSION_COOKIE_SAMESITE'] = 'Lax'\ndef f():\n    session['u'] = 1\n", nil},
		{"session configured through update()", app + talisman + "app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE='Lax')\ndef f():\n    session['u'] = 1\n", nil},
		{"session configured in a class", app + talisman + "class Config:\n    SESSION_COOKIE_SECURE = True\n    SESSION_COOKIE_SAMESITE = 'Strict'\ndef f():\n    session.get('u')\n", nil},
		{"session secure explicitly off", app + talisman + "app.config['SESSION_COOKIE_SECURE'] = False\napp.config['SESSION_COOKIE_SAMESITE'] = 'Lax'\ndef f():\n    session['u'] = 1\n", []string{RuleCookieFlags + "@app.py:5"}},
		{"session httponly off", app + talisman + "app.config['SESSION_COOKIE_SECURE'] = True\napp.config['SESSION_COOKIE_SAMESITE'] = 'Lax'\napp.config['SESSION_COOKIE_HTTPONLY'] = False\ndef f():\n    session['u'] = 1\n", []string{RuleCookieFlags + "@app.py:7"}},
		{"session never used", app + talisman, nil},
		// Routes
		{"route without login, siblings have it", app + talisman + "@app.route('/a')\n@login_required\ndef a(): pass\n@app.route('/b', methods=['POST'])\ndef b(): pass\n", []string{RuleRouteNoAuth + "@app.py:8"}},
		{"all routes protected", app + talisman + "@app.route('/a')\n@login_required\ndef a(): pass\n@app.get('/b')\n@jwt_required()\ndef b(): pass\n", nil},
		{"no route protected", app + talisman + "@app.route('/a')\ndef a(): pass\n@app.route('/b')\ndef b(): pass\n", nil},
		{"public routes skipped", app + talisman + "@app.route('/a')\n@login_required\ndef a(): pass\n@app.route('/login', methods=['POST'])\ndef l(): pass\n@app.route('/health')\ndef h(): pass\n", nil},
		{"before_request is a global guard", app + talisman + "@app.before_request\ndef guard(): pass\n@app.route('/a')\n@login_required\ndef a(): pass\n@app.route('/b')\ndef b(): pass\n", nil},
		{"blueprint routes", app + talisman + "@bp.route('/a')\n@auth.login_required\ndef a(): pass\n@bp.post('/b')\ndef b(): pass\n", []string{RuleRouteNoAuth + "@app.py:8"}},
		{"decorators after the route", app + talisman + "@app.route('/a')\n@login_required\ndef a(): pass\n@login_required\n@app.route('/b')\ndef b(): pass\n@app.route('/c')\n@cache.cached(timeout=5)\ndef c(): pass\n", []string{RuleRouteNoAuth + "@app.py:11"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scan(t, map[string]string{"app.py": tc.src}, "flask")
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if g := got(res); !slices.Equal(g, want) {
				t.Fatalf("findings = %v, want %v", g, want)
			}
		})
	}
}

func TestFindingFields(t *testing.T) {
	res := scan(t, map[string]string{"app.js": "const app = express();\napp.use(cors({ origin: '*', credentials: true }));\napp.get('/a', requireAuth, a);\napp.post('/b', b);\n"}, "express")
	if len(res.Findings) != 3 {
		t.Fatalf("findings = %v", got(res))
	}
	for _, f := range res.Findings {
		if f.Tool != Tool || f.ID == "" || f.Title == "" || f.Risk == "" || f.Solution == "" || len(f.CWE) == 0 || f.Category != engine.CategorySecurity || f.Location.File != "app.js" || f.Location.Line == 0 {
			t.Errorf("incomplete finding %+v", f)
		}
		if f.RuleID == RuleRouteNoAuth && (!strings.Contains(f.Title, "heuristic") || f.Severity != engine.SeverityMedium) {
			t.Errorf("route finding must be labelled a heuristic and rank a write route medium: %+v", f)
		}
		if f.RuleID == RuleCORSCredentials && f.Severity != engine.SeverityHigh {
			t.Errorf("cors+credentials must be high: %+v", f)
		}
	}
	if res.Tool != "web-security" || !slices.Contains(res.Categories, engine.CategorySecurity) {
		t.Errorf("result = %+v", res)
	}
}

func TestApplies(t *testing.T) {
	c := New()
	for _, tc := range []struct {
		fws  []string
		want bool
	}{{[]string{"express"}, true}, {[]string{"flask"}, true}, {[]string{"react", "express"}, true}, {[]string{"django"}, false}, {[]string{"react"}, false}, {nil, false}} {
		if got := c.Applies(engine.Project{Frameworks: tc.fws}); got != tc.want {
			t.Errorf("Applies(%v) = %v, want %v", tc.fws, got, tc.want)
		}
	}
}

func TestScanHonesty(t *testing.T) {
	// Detected but nothing to read: not checked, with the reason; never a pass.
	res := scan(t, map[string]string{"README.md": "hi"}, "express")
	if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "Express was detected") || len(res.Findings) != 0 {
		t.Fatalf("result = %s %q", res.Status, res.Reason)
	}
	// One stack analysed, the other has no source: the result stands, and says what was skipped.
	res = scan(t, map[string]string{"app.js": helmetApp}, "express", "flask")
	if res.Status != engine.StatusPass || !strings.Contains(res.Reason, "Flask was detected") {
		t.Fatalf("result = %s %q", res.Status, res.Reason)
	}
	// Test files do not count as the app.
	res = scan(t, map[string]string{"app.test.js": "const app = express();\n", "tests/a.js": "x"}, "express")
	if res.Status != engine.StatusNotChecked {
		t.Fatalf("only test files: %s", res.Status)
	}
	// An unreadable root is not a pass.
	bad := New().Scan(context.Background(), engine.Project{Root: filepath.Join(t.TempDir(), "missing"), Frameworks: []string{"express"}})
	if bad.Status != engine.StatusNotChecked || bad.Reason == "" {
		t.Fatalf("missing root: %+v", bad)
	}
	// Oversized files are named in the reason.
	res = scan(t, map[string]string{"app.js": helmetApp, "big.js": strings.Repeat("x", 1<<20+1)}, "express")
	if res.Status != engine.StatusPass || !strings.Contains(res.Reason, "big.js") {
		t.Fatalf("result = %s %q", res.Status, res.Reason)
	}
}

func TestMatchingIsBounded(t *testing.T) {
	// A file of unclosed brackets must not make every call scan to the end.
	src := "const app = express();\n" + strings.Repeat("app.get('/x', (", 3000) + "\n"
	res := scan(t, map[string]string{"app.js": src}, "express")
	if res.Status == "" {
		t.Fatal("no status")
	}
}

func TestHelpers(t *testing.T) {
	if !publicRoute("/api/v1/login") || !publicRoute("/") || !publicRoute("/healthz") || publicRoute("/api/users") || publicRoute("/admin") {
		t.Error("publicRoute")
	}
	for _, n := range []string{"requireAuth", "authenticate", "isAuthenticated", "verifyToken", "jwtCheck", "ensureLoggedIn", "protect", "login_required", "token_required"} {
		if !authName.MatchString(n) {
			t.Errorf("authName should match %q", n)
		}
	}
	for _, n := range []string{"list", "handler", "cache", "validate"} {
		if authName.MatchString(n) {
			t.Errorf("authName should not match %q", n)
		}
	}
}
