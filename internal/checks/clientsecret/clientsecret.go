// Package clientsecret holds the built-in checks for secrets shipped to the browser by
// Next.js, Vite, Create React App and Expo apps: browser-exposed environment variables whose
// names say they are secret, and LLM provider calls made from client-side code.
//
// The checks read source and .env files only (never run project code) and need no external tool.
// A finding never repeats a secret value: only the variable name and location are reported.
package clientsecret

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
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
const Tool = "clientsecret"

const (
	RulePublicEnvSecret = "clientsecret/public-env-secret"
	RuleLLMFromClient   = "clientsecret/llm-call-from-client"
)

// Check is the browser-exposed secret scanner.
type Check struct{}

// New returns the browser-exposed secret check.
func New() *Check { return &Check{} }

func (*Check) Name() string { return Tool }

// Applies: only for a detected Next.js, Vite, CRA or Expo app. Other stacks have no
// browser-exposed env prefix to check, so these checks are not listed (as with Biome and Ruff)
// rather than counted as a check that did not run.
func (*Check) Applies(p engine.Project) bool {
	root, err := filepath.Abs(p.Root)
	if err != nil {
		return false
	}
	return detectStack(root, p.Frameworks).any()
}

type browserStack struct {
	next, vite, cra, expo bool
}

func (s browserStack) any() bool { return s.next || s.vite || s.cra || s.expo }

// detectStack reads the project's frameworks and root package.json (plus common config file
// names) because stack detection only knows a few framework names.
func detectStack(root string, frameworks []string) browserStack {
	var st browserStack
	for _, f := range frameworks {
		switch strings.ToLower(f) {
		case "nextjs", "next":
			st.next = true
		case "vite":
			st.vite = true
		case "create-react-app", "cra":
			st.cra = true
		case "expo":
			st.expo = true
		}
	}
	for name := range packageDeps(root) {
		switch name {
		case "next":
			st.next = true
		case "vite":
			st.vite = true
		case "react-scripts":
			st.cra = true
		case "expo", "expo-router":
			st.expo = true
		}
	}
	if !st.next {
		st.next = anyFile(root, "next.config.js", "next.config.mjs", "next.config.cjs", "next.config.ts")
	}
	if !st.vite {
		st.vite = anyFile(root, "vite.config.js", "vite.config.ts", "vite.config.mjs", "vite.config.cjs", "vite.config.mts", "vite.config.cts")
	}
	return st
}

func anyFile(root string, names ...string) bool {
	for _, n := range names {
		if fi, err := os.Stat(filepath.Join(root, n)); err == nil && fi.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// packageDeps returns the dependency names of the root package.json (dependencies and
// devDependencies). A missing or malformed file yields an empty set.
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

func (c *Check) Scan(ctx context.Context, p engine.Project) engine.Result {
	res := engine.Result{Tool: c.Name(), Categories: []engine.Category{engine.CategorySecret}}
	root, err := filepath.Abs(p.Root)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot resolve project root: %v", err)
		return res
	}
	st := detectStack(root, p.Frameworks)
	if !st.any() {
		res.Status, res.Reason = engine.StatusNotChecked, "no Next.js, Vite, CRA or Expo app detected"
		return res
	}
	walk, err := srcwalk.CollectContext(ctx, root, wanted)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot read the project: %v", err)
		return res
	}
	if ctx.Err() != nil {
		res.Status, res.Reason = engine.StatusNotChecked, "cancelled"
		return res
	}
	var js, envFiles []srcwalk.File
	for _, f := range walk.Files {
		if isEnvFile(path.Base(f.Rel)) {
			envFiles = append(envFiles, f)
			continue
		}
		if srcwalk.Lang(f.Rel) == "js" && !testPath(f.Rel) {
			js = append(js, f)
		}
	}
	if len(js) == 0 && len(envFiles) == 0 {
		res.Status, res.Reason = engine.StatusNotChecked, "a browser app stack was detected but no JavaScript/TypeScript source or .env file was found"
		return res
	}
	var findings []engine.Finding
	for _, f := range envFiles {
		findings = append(findings, envFileFindings(f)...)
	}
	for _, f := range js {
		toks := lex.JS(string(f.Data))
		findings = append(findings, codeEnvFindings(f.Rel, toks)...)
		findings = append(findings, llmFindings(f.Rel, toks, st)...)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i].Location, findings[j].Location
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	res.Findings = findings
	res.Status = engine.StatusPass
	if len(findings) > 0 {
		res.Status = engine.StatusFail
	}
	if len(walk.Notes) > 0 {
		res.Reason = "not analysed: " + strings.Join(walk.Notes, "; ")
	}
	return res
}

func wanted(name string) bool {
	return srcwalk.IsSource(name) || isEnvFile(name)
}

func isEnvFile(name string) bool {
	l := strings.ToLower(name)
	return l == ".env" || strings.HasPrefix(l, ".env.")
}

// testPath: test code configures nothing for production.
func testPath(rel string) bool {
	l := strings.ToLower(rel)
	for _, d := range strings.Split(path.Dir(l), "/") {
		switch d {
		case "test", "tests", "__tests__", "testdata", "e2e", "spec", "specs", "__mocks__":
			return true
		}
	}
	base := path.Base(l)
	return strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py") || base == "conftest.py"
}

// --- env variable names -----------------------------------------------------------------------------

var browserPrefixes = []string{"NEXT_PUBLIC_", "VITE_", "REACT_APP_", "EXPO_PUBLIC_"}

func browserPrefix(name string) (string, bool) {
	for _, p := range browserPrefixes {
		if strings.HasPrefix(name, p) {
			return p, true
		}
	}
	return "", false
}

var secretWords = []string{"SECRET", "SERVICE_ROLE", "PRIVATE", "OPENAI", "ANTHROPIC", "STRIPE_SECRET", "PASSWORD", "TOKEN"}

// isSecretEnvName reports a browser-exposed variable whose name says it holds a secret. The
// allowed public names (publishable key, anon key, public key) never match.
func isSecretEnvName(name string) bool {
	prefix, ok := browserPrefix(name)
	if !ok {
		return false
	}
	rest := strings.ToUpper(strings.TrimPrefix(name, prefix))
	if strings.Contains(rest, "PUBLISHABLE") || strings.Contains(rest, "ANON") || strings.Contains(rest, "PUBLIC_KEY") {
		return false
	}
	for _, w := range secretWords {
		if strings.Contains(rest, w) {
			return true
		}
	}
	for _, seg := range strings.Split(rest, "_") {
		if seg == "SK" {
			return true
		}
	}
	return false
}

func publicEnvFinding(loc engine.Location, name, prefix, where string) engine.Finding {
	return engine.Finding{
		ID:       fmt.Sprintf("%s|%s|%s", Tool, RulePublicEnvSecret, loc),
		Tool:     Tool,
		RuleID:   RulePublicEnvSecret,
		Title:    fmt.Sprintf("%s is a browser-exposed environment variable whose name looks secret (%s)", name, where),
		Risk:     fmt.Sprintf("Variables prefixed with %s are inlined into the JavaScript bundle sent to every visitor, so %s and its value are readable by anyone. Once exposed, the key must be treated as leaked.", prefix, name),
		Solution: "Move the value to a server-only environment variable (without a browser prefix) and call the provider from a server route or API route. Rotate the exposed key and remove the browser-prefixed variable.",
		Severity: engine.SeverityHigh,
		Category: engine.CategorySecret,
		Location: loc,
		CWE:      []string{"CWE-200"},
	}
}

// --- .env files -------------------------------------------------------------------------------------

var envAssignment = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=`)

func envFileFindings(f srcwalk.File) []engine.Finding {
	var out []engine.Finding
	src := strings.ReplaceAll(string(f.Data), "\r\n", "\n")
	for i, line := range strings.Split(src, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		m := envAssignment.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[1]
		if !isSecretEnvName(name) {
			continue
		}
		prefix, _ := browserPrefix(name)
		out = append(out, publicEnvFinding(engine.Location{File: f.Rel, Line: i + 1}, name, prefix, "defined in "+f.Rel))
	}
	return out
}

// --- env reads in code ------------------------------------------------------------------------------

type envRead struct {
	name string
	line int
}

func codeEnvFindings(rel string, toks []lex.Tok) []engine.Finding {
	var out []engine.Finding
	for _, r := range envReadsJS(toks) {
		if !isSecretEnvName(r.name) {
			continue
		}
		prefix, _ := browserPrefix(r.name)
		out = append(out, publicEnvFinding(engine.Location{File: rel, Line: r.line}, r.name, prefix, "read in code"))
	}
	return out
}

// envReadsJS finds process.env.X, process.env["X"], import.meta.env.X,
// import.meta.env["X"] and `const { A, B } = process.env`.
func envReadsJS(toks []lex.Tok) []envRead {
	var out []envRead
	for i := 0; i+2 < len(toks); i++ {
		base := -1
		process := false
		switch {
		case toks[i].IsIdent("process") && toks[i+1].IsPunct(".") && toks[i+2].IsIdent("env"):
			base, process = i+2, true
		case toks[i].IsIdent("meta") && i >= 2 && toks[i-1].IsPunct(".") && toks[i-2].IsIdent("import") &&
			toks[i+1].IsPunct(".") && toks[i+2].IsIdent("env"):
			base = i + 2
		}
		if base < 0 {
			continue
		}
		next := toks[base+1:]
		switch {
		case len(next) >= 2 && next[0].IsPunct(".") && next[1].Kind == lex.Ident:
			out = append(out, envRead{next[1].Text, next[1].Line})
		case len(next) >= 3 && next[0].IsPunct("[") && next[1].Kind == lex.Str && next[2].IsPunct("]"):
			out = append(out, envRead{next[1].Text, next[1].Line})
		}
		if !process {
			continue
		}
		// const { A, B: renamed, C = "default" } = process.env
		if p := i - 1; p >= 1 && toks[p].IsPunct("=") && toks[p-1].IsPunct("}") {
			open := p - 2
			for open >= 0 && !toks[open].IsPunct("{") && p-open < 200 {
				open--
			}
			if open >= 0 && toks[open].IsPunct("{") {
				expectName := true
				for _, t := range toks[open+1 : p-1] {
					switch {
					case t.IsPunct(","):
						expectName = true
					case expectName && t.Kind == lex.Ident:
						out = append(out, envRead{t.Text, t.Line})
						expectName = false
					default:
						expectName = false
					}
				}
			}
		}
	}
	return out
}

// --- LLM calls from client code ---------------------------------------------------------------------

func llmFindings(rel string, toks []lex.Tok, st browserStack) []engine.Finding {
	if !isClientFile(rel, toks, st) {
		return nil
	}
	type hit struct {
		line int
		what string
	}
	var hits []hit
	for i, t := range toks {
		if t.Kind == lex.Str {
			l := strings.ToLower(t.Text)
			if strings.Contains(l, "api.openai.com") || strings.Contains(l, "api.anthropic.com") {
				hits = append(hits, hit{t.Line, "calls an LLM provider API directly"})
			}
		}
		if t.IsIdent("new") && i+1 < len(toks) && toks[i+1].Kind == lex.Ident {
			switch toks[i+1].Text {
			case "OpenAI", "OpenAIApi", "Anthropic":
				hits = append(hits, hit{t.Line, "constructs a " + toks[i+1].Text + " client"})
			}
		}
	}
	if len(hits) == 0 {
		return nil
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].line < hits[j].line })
	loc := engine.Location{File: rel, Line: hits[0].line}
	return []engine.Finding{{
		ID:       fmt.Sprintf("%s|%s|%s", Tool, RuleLLMFromClient, loc),
		Tool:     Tool,
		RuleID:   RuleLLMFromClient,
		Title:    "Client-side code " + hits[0].what + " (the LLM key is exposed to the browser)",
		Risk:     "Anything in client-side JavaScript is downloadable by every visitor, so an API key used here can be copied and abused at your cost; browser-side provider calls also usually fail CORS or reveal prompts and keys.",
		Solution: "Call the LLM from a server route, server action or backend where the API key stays on the server; have the browser call your own endpoint, and do not give the key a browser-exposed prefix.",
		Severity: engine.SeverityHigh,
		Category: engine.CategorySecret,
		Location: loc,
		CWE:      []string{"CWE-200"},
	}}
}

// isClientFile reports whether a source file runs in the browser: it starts with a "use client"
// directive, or it lives under src/, pages/ or components/ of a Vite or CRA app.
func isClientFile(rel string, toks []lex.Tok, st browserStack) bool {
	if hasUseClient(toks) {
		return true
	}
	if !(st.vite || st.cra) {
		return false
	}
	segs := strings.Split(path.Clean(strings.ReplaceAll(rel, "\\", "/")), "/")
	if len(segs) < 2 {
		return false
	}
	return slices.Contains([]string{"src", "pages", "components"}, segs[0])
}

// hasUseClient looks for a "use client" directive before the first real statement. Comments
// and whitespace are already gone from the token stream.
func hasUseClient(toks []lex.Tok) bool {
	for i := 0; i < len(toks) && i < 8; i++ {
		t := toks[i]
		if t.Kind == lex.Str {
			if strings.TrimSpace(t.Text) == "use client" {
				return true
			}
			continue
		}
		if t.IsPunct(";") || t.IsPunct("(") || t.IsPunct(")") {
			continue
		}
		return false
	}
	return false
}
