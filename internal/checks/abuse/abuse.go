// Package abuse holds built-in checks for two abuse-prone spots in AI-built web apps:
// payment webhook handlers that trust the request body without verifying the provider's
// signature, and login/signup/AI endpoints that have no visible rate limit.
//
// The checks are read-only token/source heuristics over JS/TS and Python routes (never run
// project code). Rate limiting configured outside the inspected route (gateway, WAF, unknown
// middleware) is invisible, so the rate-limit finding says "(heuristic)".
package abuse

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
const Tool = "abuse"

const (
	RuleUnsignedWebhook  = "abuse/unsigned-webhook"
	RuleMissingRateLimit = "abuse/missing-rate-limit"
)

// Check is the webhook and rate-limit scanner.
type Check struct{}

// New returns the abuse check.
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
		res.Findings = append(res.Findings, scanFile(f.Rel, lang, toks)...)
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

func scanFile(file, lang string, toks []lex.Tok) []engine.Finding {
	var out []engine.Finding
	out = append(out, checkPaymentWebhook(file, lang, toks)...)
	out = append(out, checkRateLimits(file, lang, toks)...)
	return out
}

func makeFinding(rule string, sev engine.Severity, loc engine.Location, title, risk, solution, cwe, owasp string) engine.Finding {
	f := engine.Finding{
		ID: fmt.Sprintf("%s|%s|%s", Tool, rule, loc), Tool: Tool, RuleID: rule,
		Title: title, Risk: risk, Solution: solution,
		Severity: sev, Category: engine.CategorySecurity, Location: loc,
		CWE: []string{cwe},
	}
	if owasp != "" {
		f.OWASP = []string{owasp}
	}
	return f
}

// --- payment webhooks --------------------------------------------------------------------------

var nextAppRoute = regexp.MustCompile(`(^|/)app/.*/route\.(js|jsx|ts|tsx|mjs|cjs)$`)
var nextPagesAPI = regexp.MustCompile(`(^|/)pages/api/.*\.(js|jsx|ts|tsx|mjs|cjs)$`)

func isNextRouteFile(file string) bool {
	rel := filepath.ToSlash(file)
	return nextAppRoute.MatchString(rel) || nextPagesAPI.MatchString(rel)
}

var paymentEvents = []string{
	"checkout.session.completed", "checkout.session.async_payment_succeeded",
	"payment_intent.succeeded", "payment_intent.payment_failed",
	"invoice.paid", "invoice.payment_succeeded", "customer.subscription.",
}

func checkPaymentWebhook(file, lang string, toks []lex.Tok) []engine.Finding {
	pathLower := strings.ToLower(filepath.ToSlash(file))
	mentionsWebhook := strings.Contains(pathLower, "webhook")
	mentionsStripe := strings.Contains(pathLower, "stripe")
	eventHit := false
	for _, t := range toks {
		if t.Kind != lex.Ident && t.Kind != lex.Str {
			continue
		}
		l := strings.ToLower(t.Text)
		if strings.Contains(l, "webhook") {
			mentionsWebhook = true
		}
		if strings.Contains(l, "stripe") {
			mentionsStripe = true
		}
		for _, ev := range paymentEvents {
			if strings.Contains(l, ev) {
				eventHit = true
			}
		}
	}
	candidate := (mentionsWebhook && (mentionsStripe || eventHit)) ||
		(eventHit && (isNextRouteFile(file) || hasRoutePattern(toks)))
	if !candidate {
		return nil
	}
	if webhookVerified(toks) {
		return nil
	}
	loc := webhookLocation(file, lang, toks)
	f := makeFinding(RuleUnsignedWebhook, engine.SeverityHigh, loc,
		"Payment webhook handles Stripe events without signature verification",
		"The handler trusts the posted JSON as a payment event. Anyone can send a fake `checkout.session.completed` "+
			"event and upgrade their account or mark an order as paid without paying.",
		"Read the raw request body and verify the signature before parsing the event: "+
			"`stripe.webhooks.constructEvent(rawBody, request.headers.get(\"stripe-signature\"), process.env.STRIPE_WEBHOOK_SECRET)` "+
			"(Python: `stripe.Webhook.construct_event(payload, sig_header, secret)`). Reject missing/invalid signatures with 400 "+
			"and only act on the verified event.", "CWE-347", "A08:2021")
	f.Subject = "stripe"
	return []engine.Finding{f}
}

// webhookVerified is true when the file shows a signature check (Stripe's constructEvent or an
// explicit verify*Signature / HMAC check).
func webhookVerified(toks []lex.Tok) bool {
	for _, t := range toks {
		if t.Kind != lex.Ident && t.Kind != lex.Str {
			continue
		}
		l := strings.ToLower(t.Text)
		if strings.Contains(l, "constructevent") || strings.Contains(l, "construct_event") ||
			strings.Contains(l, "verifysignature") || strings.Contains(l, "verify_signature") ||
			strings.Contains(l, "verifywebhook") || strings.Contains(l, "verify_webhook") {
			return true
		}
	}
	// Manual HMAC check over the raw body with the stripe-signature header.
	hasHMAC, hasSigHeader := false, false
	for _, t := range toks {
		l := strings.ToLower(t.Text)
		if strings.Contains(l, "createhmac") || strings.Contains(l, "hmac") {
			hasHMAC = true
		}
		if strings.Contains(l, "stripe-signature") || strings.Contains(l, "stripe_signature") {
			hasSigHeader = true
		}
	}
	return hasHMAC && hasSigHeader
}

func hasRoutePattern(toks []lex.Tok) bool {
	for i := 0; i+3 < len(toks); i++ {
		if toks[i].Kind == lex.Ident && isRouterReceiver(toks[i].Text) &&
			toks[i+1].IsPunct(".") && toks[i+2].Kind == lex.Ident && toks[i+3].IsPunct("(") {
			return true
		}
		if toks[i].IsPunct("@") {
			return true
		}
		if toks[i].IsIdent("def") {
			return true
		}
	}
	return false
}

func webhookLocation(file, lang string, toks []lex.Tok) engine.Location {
	line := 0
	// Prefer the point where the request body is parsed, else the handler declaration.
	for i := 0; i+1 < len(toks) && line == 0; i++ {
		if toks[i].IsPunct(".") && toks[i+1].IsIdent("json") {
			line = toks[i+1].Line
		}
	}
	if line == 0 && lang == "py" {
		for _, t := range toks {
			if t.IsIdent("def") {
				line = t.Line
				break
			}
		}
	}
	if line == 0 {
		for _, t := range toks {
			if t.IsIdent("export") || t.IsIdent("function") || t.IsIdent("app") || t.IsIdent("router") {
				line = t.Line
				break
			}
		}
	}
	if line == 0 {
		line = 1
	}
	return engine.Location{File: file, Line: line}
}

// --- rate limits -------------------------------------------------------------------------------

var rateLimitWords = []string{
	"ratelimit", "rate_limit", "rate-limit", "ratelimiter", "limiter", "throttle", "slowdown",
	"slowapi", "express-rate-limit", "upstash", "arcjet", "bottleneck", "limitreq",
}

func hasRateLimit(toks []lex.Tok) bool {
	for _, t := range toks {
		if t.Kind != lex.Ident && t.Kind != lex.Str {
			continue
		}
		l := strings.ToLower(t.Text)
		for _, w := range rateLimitWords {
			if strings.Contains(l, w) {
				return true
			}
		}
	}
	return false
}

type endpointKind int

const (
	endpointNone endpointKind = iota
	endpointAuth
	endpointAI
)

// classifyEndpoint maps a URL path or relative file path to an auth or AI endpoint.
func classifyEndpoint(path string) endpointKind {
	l := strings.ToLower(filepath.ToSlash(path))
	if i := strings.IndexAny(l, "?#"); i >= 0 {
		l = l[:i]
	}
	for _, seg := range strings.Split(l, "/") {
		seg = strings.TrimSpace(seg)
		switch {
		case seg == "login" || seg == "signin" || seg == "sign-in" || seg == "signup" || seg == "sign-up" ||
			seg == "register" || seg == "logout" || strings.Contains(seg, "login") || strings.Contains(seg, "signup") ||
			strings.Contains(seg, "signin") || strings.Contains(seg, "register"):
			return endpointAuth
		case seg == "auth" || strings.Contains(seg, "password-reset") || strings.Contains(seg, "forgot-password") ||
			strings.Contains(seg, "reset-password"):
			return endpointAuth
		case seg == "chat" || seg == "ai" || seg == "openai" || seg == "anthropic" || seg == "llm" ||
			seg == "completion" || seg == "completions" || seg == "generate" || seg == "prompt" ||
			strings.Contains(seg, "chat"):
			return endpointAI
		}
	}
	return endpointNone
}

// isAISource spots calls to LLM providers even when the route path does not say chat/ai.
func isAISource(toks []lex.Tok) bool {
	for _, t := range toks {
		if t.Kind != lex.Ident && t.Kind != lex.Str {
			continue
		}
		l := strings.ToLower(t.Text)
		if strings.Contains(l, "api.openai.com") || strings.Contains(l, "api.anthropic.com") ||
			l == "openai" || l == "anthropic" || strings.HasPrefix(l, "@anthropic-ai/") ||
			strings.Contains(l, "openai_api") || strings.Contains(l, "anthropic_api") {
			return true
		}
	}
	return false
}

func checkRateLimits(file, lang string, toks []lex.Tok) []engine.Finding {
	var out []engine.Finding
	if isNextRouteFile(file) {
		kind := classifyEndpoint(file)
		if kind == endpointNone && isAISource(toks) {
			kind = endpointAI
		}
		if kind == endpointNone || hasRateLimit(toks) {
			return nil
		}
		return []engine.Finding{rateLimitFinding(file, kind, routeDeclarationLine(toks), filepath.ToSlash(file))}
	}
	if lang == "py" {
		if hasRateLimit(toks) {
			return nil
		}
		for _, path := range pythonRoutePaths(toks) {
			kind := classifyEndpoint(path.path)
			if kind == endpointNone && isAISource(toks) {
				kind = endpointAI
			}
			if kind == endpointNone {
				continue
			}
			out = append(out, rateLimitFinding(file, kind, path.line, path.path))
		}
		return out
	}
	// Express-style route registrations.
	globalLimited := globalRateLimit(toks)
	for _, r := range expressRoutes(toks) {
		if hasRateLimit(r.toks) {
			continue
		}
		kind := classifyEndpoint(r.path)
		if kind == endpointNone && isAISource(r.toks) {
			kind = endpointAI
		}
		if kind == endpointNone || globalLimited {
			continue
		}
		out = append(out, rateLimitFinding(file, kind, r.line, r.path))
	}
	return out
}

func rateLimitFinding(file string, kind endpointKind, line int, subject string) engine.Finding {
	if line <= 0 {
		line = 1
	}
	loc := engine.Location{File: file, Line: line}
	label := ""
	title := ""
	sev := engine.SeverityHigh
	risk := ""
	solution := ""
	cwe := "CWE-307"
	owasp := "A07:2021"
	switch kind {
	case endpointAuth:
		label = "auth"
		switch {
		case strings.Contains(strings.ToLower(subject), "signup") || strings.Contains(strings.ToLower(subject), "sign-up") || strings.Contains(strings.ToLower(subject), "register"):
			label = "signup"
		case strings.Contains(strings.ToLower(subject), "login") || strings.Contains(strings.ToLower(subject), "signin") || strings.Contains(strings.ToLower(subject), "sign-in"):
			label = "login"
		}
		prefix := "Authentication"
		if label == "login" {
			prefix = "Login"
		} else if label == "signup" {
			prefix = "Signup"
		}
		title = fmt.Sprintf("%s endpoint has no rate limit (heuristic)", prefix)
		risk = "Nothing in this handler or route limits repeated requests. Passwords and tokens can be guessed " +
			"without limit, accounts can be enumerated, and fake signups can flood the system. " +
			"(Heuristic: it looks for rate-limiter names in this route/file; limits set in a gateway or unknown middleware are invisible.)"
		solution = "Add rate limiting keyed by client IP and account (for example express-rate-limit, Upstash Ratelimit or Flask-Limiter), " +
			"with strict limits on failed attempts, a short window, and backoff or lockout."
	case endpointAI:
		label = "ai"
		sev = engine.SeverityMedium
		title = "AI endpoint has no rate limit (heuristic)"
		risk = "Anyone who can reach this endpoint can call the AI provider repeatedly and run up the bill or exhaust capacity. " +
			"(Heuristic: it looks for rate-limiter names in this route/file; limits set in a gateway or unknown middleware are invisible.)"
		solution = "Add per-user and per-IP rate limits and quotas before the AI provider call, require authentication where appropriate, " +
			"and cap tokens/requests per day."
		cwe = "CWE-770"
		owasp = "A04:2021"
	}
	f := makeFinding(RuleMissingRateLimit, sev, loc, title, risk, solution, cwe, owasp)
	f.Subject = label + ":" + subject
	return f
}

func routeDeclarationLine(toks []lex.Tok) int {
	for i := 0; i+1 < len(toks); i++ {
		if toks[i].IsIdent("export") {
			return toks[i].Line
		}
	}
	for _, t := range toks {
		if t.IsIdent("function") || t.IsIdent("def") || t.IsIdent("app") || t.IsIdent("router") {
			return t.Line
		}
	}
	return 1
}

type routeMatch struct {
	method string
	path   string
	line   int
	toks   []lex.Tok
}

func isRouterReceiver(name string) bool {
	switch strings.ToLower(name) {
	case "app", "router", "server", "api":
		return true
	}
	return false
}

// expressRoutes finds app.get('/x', ...), router.post('/login', ...) calls.
func expressRoutes(toks []lex.Tok) []routeMatch {
	var out []routeMatch
	for i := 0; i+4 < len(toks); i++ {
		if toks[i].Kind != lex.Ident || !isRouterReceiver(toks[i].Text) {
			continue
		}
		if !toks[i+1].IsPunct(".") || toks[i+2].Kind != lex.Ident {
			continue
		}
		method := strings.ToLower(toks[i+2].Text)
		switch method {
		case "get", "post", "put", "patch", "delete", "all":
		default:
			continue
		}
		if !toks[i+3].IsPunct("(") || toks[i+4].Kind != lex.Str {
			continue
		}
		end := matching(toks, i+3)
		if end < 0 {
			continue
		}
		out = append(out, routeMatch{
			method: method, path: toks[i+4].Text, line: toks[i+4].Line,
			toks: toks[i : end+1],
		})
		i = end
	}
	return out
}

func globalRateLimit(toks []lex.Tok) bool {
	for i := 0; i+3 < len(toks); i++ {
		if toks[i].Kind == lex.Ident && isRouterReceiver(toks[i].Text) &&
			toks[i+1].IsPunct(".") && toks[i+2].IsIdent("use") && toks[i+3].IsPunct("(") {
			end := matching(toks, i+3)
			if end < 0 {
				end = min(len(toks), i+20)
			}
			if hasRateLimit(toks[i+3 : end+1]) {
				return true
			}
		}
	}
	return false
}

type pythonRoute struct {
	path string
	line int
}

// pythonRoutePaths finds Flask/FastAPI decorators such as @app.route("/login") and @app.post("/chat").
func pythonRoutePaths(toks []lex.Tok) []pythonRoute {
	var out []pythonRoute
	for i := 0; i+5 < len(toks); i++ {
		if !toks[i].IsPunct("@") || toks[i+1].Kind != lex.Ident || !toks[i+2].IsPunct(".") || toks[i+3].Kind != lex.Ident {
			continue
		}
		dec := strings.ToLower(toks[i+3].Text)
		switch dec {
		case "route", "get", "post", "put", "patch", "delete":
		default:
			continue
		}
		if !toks[i+4].IsPunct("(") || toks[i+5].Kind != lex.Str {
			continue
		}
		out = append(out, pythonRoute{path: toks[i+5].Text, line: toks[i+5].Line})
	}
	return out
}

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
