// Package supabase holds the built-in checks for Supabase apps: a service_role key used in
// client-side code (it bypasses row level security), and tables created in public schema without
// row level security (or with it explicitly disabled).
//
// The checks read source and SQL files only (never run project code) and need no external tool.
package supabase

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
const Tool = "supabase"

const (
	RuleServiceRoleClient = "supabase/service-role-client"
	RuleTableWithoutRLS   = "supabase/table-without-rls"
)

// Check is the Supabase scanner.
type Check struct{}

// New returns the Supabase check.
func New() *Check { return &Check{} }

func (*Check) Name() string { return Tool }

// Applies: only when a supabase/ directory or the @supabase/supabase-js dependency is present.
// Other projects are not listed rather than counted as a check that did not run.
func (*Check) Applies(p engine.Project) bool {
	root, err := filepath.Abs(p.Root)
	if err != nil {
		return false
	}
	return detectStack(root).any()
}

type stack struct {
	dir, dep, vite, cra bool
}

func (s stack) any() bool { return s.dir || s.dep }

func detectStack(root string) stack {
	var st stack
	if fi, err := os.Stat(filepath.Join(root, "supabase")); err == nil && fi.IsDir() {
		st.dir = true
	}
	for name := range packageDeps(root) {
		switch name {
		case "@supabase/supabase-js":
			st.dep = true
		case "vite":
			st.vite = true
		case "react-scripts":
			st.cra = true
		}
	}
	if !st.vite {
		for _, n := range []string{"vite.config.js", "vite.config.ts", "vite.config.mjs", "vite.config.cjs", "vite.config.mts", "vite.config.cts"} {
			if fi, err := os.Stat(filepath.Join(root, n)); err == nil && fi.Mode().IsRegular() {
				st.vite = true
				break
			}
		}
	}
	return st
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

func (c *Check) Scan(ctx context.Context, p engine.Project) engine.Result {
	res := engine.Result{Tool: c.Name(), Categories: []engine.Category{engine.CategorySecurity}}
	root, err := filepath.Abs(p.Root)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot resolve project root: %v", err)
		return res
	}
	st := detectStack(root)
	if !st.any() {
		res.Status, res.Reason = engine.StatusNotChecked, "no supabase/ directory or @supabase/supabase-js dependency detected"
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
	var js, sqls []srcwalk.File
	for _, f := range walk.Files {
		if strings.EqualFold(path.Ext(f.Rel), ".sql") {
			if isSupabaseSQL(f.Rel) {
				sqls = append(sqls, f)
			}
			continue
		}
		if srcwalk.Lang(f.Rel) == "js" && !testPath(f.Rel) {
			js = append(js, f)
		}
	}
	var findings []engine.Finding
	findings = append(findings, serviceRoleFindings(js, st)...)
	findings = append(findings, rlsFindings(sqls)...)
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
	var notes []string
	if len(sqls) == 0 {
		notes = append(notes, "no Supabase SQL migration or schema.sql found; row level security was not checked")
	}
	if len(js) == 0 {
		notes = append(notes, "no JavaScript/TypeScript source found; client-side service_role use was not checked")
	}
	notes = append(notes, walk.Notes...)
	switch {
	case len(findings) > 0:
		res.Status = engine.StatusFail
		res.Reason = strings.Join(notes, "; ")
	case len(notes) > 0:
		res.Status = engine.StatusNotChecked
		res.Reason = strings.Join(notes, "; ")
	default:
		res.Status = engine.StatusPass
	}
	return res
}

func wanted(name string) bool {
	return srcwalk.IsSource(name) || strings.EqualFold(path.Ext(name), ".sql")
}

func isSupabaseSQL(rel string) bool {
	l := strings.ToLower(strings.ReplaceAll(rel, "\\", "/"))
	return strings.HasPrefix(l, "supabase/migrations/") && strings.HasSuffix(l, ".sql") ||
		path.Base(l) == "schema.sql"
}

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

// --- service_role key in client code ----------------------------------------------------------------

var browserPrefixes = []string{"NEXT_PUBLIC_", "VITE_", "REACT_APP_", "EXPO_PUBLIC_"}

func browserExposed(toks []lex.Tok) bool {
	for _, t := range toks {
		if t.Kind != lex.Ident && t.Kind != lex.Str {
			continue
		}
		for _, p := range browserPrefixes {
			if strings.HasPrefix(t.Text, p) {
				return true
			}
		}
	}
	return false
}

func containsServiceRole(toks []lex.Tok) bool {
	for _, t := range toks {
		if strings.Contains(strings.ToLower(t.Text), "service_role") {
			return true
		}
	}
	return false
}

func serviceRoleFindings(files []srcwalk.File, st stack) []engine.Finding {
	var out []engine.Finding
	for _, f := range files {
		toks := lex.JS(string(f.Data))
		client := isClientFile(f.Rel, toks, st)
		for i := 0; i+1 < len(toks); i++ {
			if !toks[i].IsIdent("createClient") || !toks[i+1].IsPunct("(") {
				continue
			}
			end := matching(toks, i+1)
			if end < 0 {
				continue
			}
			args := splitArgs(toks[i+2 : end])
			if len(args) < 2 {
				continue
			}
			keyArg := args[1]
			expr := resolveAlias(toks, keyArg, i)
			if !containsServiceRole(keyArg) && !containsServiceRole(expr) {
				continue
			}
			browser := browserExposed(expr) || browserExposed(keyArg)
			if !client && !browser {
				continue
			}
			loc := engine.Location{File: f.Rel, Line: toks[i].Line}
			title := "Supabase service_role key is used in client-side code"
			risk := "The service_role key bypasses every row level security policy, so anyone who gets it can read, change and delete every table. Client-side code is downloadable by every visitor."
			if browser {
				title = "Supabase client is created with a browser-exposed service_role key"
				risk = "A browser-exposed variable is inlined into the JavaScript bundle, so this service_role key is readable by every visitor and bypasses every row level security policy."
			}
			out = append(out, engine.Finding{
				ID:       fmt.Sprintf("%s|%s|%s", Tool, RuleServiceRoleClient, loc),
				Tool:     Tool,
				RuleID:   RuleServiceRoleClient,
				Title:    title,
				Risk:     risk,
				Solution: "Never use the service_role key in browser code: keep it in a server-only module or API route (without a browser-exposed prefix), use the anon/publishable key on the client, and rotate the exposed key.",
				Severity: engine.SeverityCritical,
				Category: engine.CategorySecurity,
				Location: loc,
				CWE:      []string{"CWE-269"},
			})
		}
	}
	return out
}

// maxBracketScan bounds one bracket match so an unclosed bracket in a huge file cannot make the
// scan quadratic.
const maxBracketScan = 4000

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

// resolveAlias follows one simple variable binding before the call (`const key = ...`) so
// `createClient(url, key)` sees the expression assigned to key.
func resolveAlias(toks []lex.Tok, arg []lex.Tok, call int) []lex.Tok {
	if len(arg) != 1 || arg[0].Kind != lex.Ident {
		return arg
	}
	name := arg[0].Text
	for j := call - 1; j >= 0; j-- {
		if !toks[j].IsIdent(name) || j+1 >= len(toks) || !toks[j+1].IsPunct("=") {
			continue
		}
		if j > 0 && toks[j-1].IsPunct(".") {
			continue
		}
		if j+2 < len(toks) && toks[j+2].IsPunct("=") {
			continue
		}
		var out []lex.Tok
		depth := 0
	collect:
		for k := j + 2; k < len(toks) && len(out) < 100; k++ {
			t := toks[k]
			if t.Kind == lex.Punct {
				switch t.Text {
				case "(", "[", "{":
					depth++
				case ")", "]", "}":
					if depth == 0 {
						break collect
					}
					depth--
				case ";":
					if depth == 0 {
						break collect
					}
				}
			}
			if depth == 0 && k > j+2 && t.Kind == lex.Ident {
				switch t.Text {
				case "const", "let", "var", "function", "export", "return", "if", "for", "while", "class":
					break collect
				}
			}
			out = append(out, t)
		}
		if len(out) > 0 {
			return out
		}
	}
	return arg
}

func isClientFile(rel string, toks []lex.Tok, st stack) bool {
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

// --- SQL row level security -------------------------------------------------------------------------

type sqlTable struct {
	name string
	loc  engine.Location
}

type sqlDisable struct {
	name string
	loc  engine.Location
}

// stripSQL blanks line and block comments and single-quoted strings while keeping newlines, so
// line numbers stay correct and DDL text inside a comment or string never matches. Double-quoted
// identifiers are kept because table names are often quoted.
func stripSQL(src string) string {
	b := []byte(src)
	out := make([]byte, len(b))
	copy(out, b)
	blank := func(i int) {
		if b[i] != '\n' {
			out[i] = ' '
		}
	}
	for i := 0; i < len(b); {
		switch {
		case b[i] == '-' && i+1 < len(b) && b[i+1] == '-':
			for i < len(b) && b[i] != '\n' {
				blank(i)
				i++
			}
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '*':
			depth := 0
			for i < len(b) {
				if i+1 < len(b) && b[i] == '/' && b[i+1] == '*' {
					depth++
					blank(i)
					blank(i + 1)
					i += 2
					continue
				}
				if i+1 < len(b) && b[i] == '*' && b[i+1] == '/' {
					depth--
					blank(i)
					blank(i + 1)
					i += 2
					if depth == 0 {
						break
					}
					continue
				}
				blank(i)
				i++
			}
		case b[i] == '\'':
			blank(i)
			i++
			for i < len(b) {
				if b[i] == '\'' {
					if i+1 < len(b) && b[i+1] == '\'' {
						blank(i)
						blank(i + 1)
						i += 2
						continue
					}
					blank(i)
					i++
					break
				}
				blank(i)
				i++
			}
		case b[i] == '"':
			i++
			for i < len(b) {
				if b[i] == '"' {
					if i+1 < len(b) && b[i+1] == '"' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
		default:
			i++
		}
	}
	return string(out)
}

var (
	createTableSQL = regexp.MustCompile(`(?i)\bcreate\s+(?:unlogged\s+|temp(?:orary)?\s+)?table\s+(?:if\s+not\s+exists\s+)?((?:"[^"]+"|[a-z_][a-z0-9_$]*)\s*\.\s*)?("[^"]+"|[a-z_][a-z0-9_$]*)`)
	rlsSQL         = regexp.MustCompile(`(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?((?:"[^"]+"|[a-z_][a-z0-9_$]*)\s*\.\s*)?("[^"]+"|[a-z_][a-z0-9_$]*)\s+(enable|disable)\s+row\s+level\s+security\b`)
)

func cleanIdent(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `"`)
	return strings.ToLower(s)
}

// publicTable returns the lowercase table name when the qualified name is in schema public (or
// unqualified, which PostgreSQL resolves through search_path to public by default).
func publicTable(schema, table string) (string, bool) {
	s := cleanIdent(schema)
	if s != "" && s != "public" {
		return "", false
	}
	return cleanIdent(table), cleanIdent(table) != ""
}

func lineAt(src string, offset int) int {
	return 1 + strings.Count(src[:offset], "\n")
}

func rlsFindings(files []srcwalk.File) []engine.Finding {
	enabled := map[string]bool{}
	var creates []sqlTable
	var disables []sqlDisable
	for _, f := range files {
		stripped := stripSQL(string(f.Data))
		for _, g := range createTableSQL.FindAllStringSubmatchIndex(stripped, -1) {
			schema := submatch(stripped, g, 1)
			table := submatch(stripped, g, 2)
			name, ok := publicTable(schema, table)
			if !ok {
				continue
			}
			creates = append(creates, sqlTable{name: name, loc: engine.Location{File: f.Rel, Line: lineAt(stripped, g[0])}})
		}
		for _, m := range rlsSQL.FindAllStringSubmatchIndex(stripped, -1) {
			schema := submatch(stripped, m, 1)
			table := submatch(stripped, m, 2)
			action := strings.ToLower(submatch(stripped, m, 3))
			name, ok := publicTable(schema, table)
			if !ok {
				continue
			}
			loc := engine.Location{File: f.Rel, Line: lineAt(stripped, m[0])}
			switch action {
			case "enable":
				enabled[name] = true
			case "disable":
				disables = append(disables, sqlDisable{name: name, loc: loc})
			}
		}
	}
	var out []engine.Finding
	for _, t := range creates {
		if enabled[t.name] {
			continue
		}
		out = append(out, rlsFinding(RuleTableWithoutRLS, engine.SeverityHigh, t.loc,
			fmt.Sprintf("Table %q has no row level security enabled", t.name),
			"Supabase exposes the public schema through its API. Without `enable row level security` and policies, the anon/public key can read and change every row in this table, including other users' data.",
			fmt.Sprintf("Add a migration with `alter table public.%s enable row level security;` and policies for select, insert, update and delete that match the signed-in user.", t.name)))
	}
	for _, d := range disables {
		out = append(out, rlsFinding(RuleTableWithoutRLS, engine.SeverityHigh, d.loc,
			fmt.Sprintf("Migration disables row level security on table %q", d.name),
			"Disabling row level security exposes every row of the table through Supabase's API: the anon/public key can read and modify all data.",
			fmt.Sprintf("Remove `disable row level security` and keep `alter table public.%s enable row level security;` with policies for each operation.", d.name)))
	}
	return out
}

func submatch(src string, idx []int, group int) string {
	i := group * 2
	if i+1 >= len(idx) || idx[i] < 0 {
		return ""
	}
	return src[idx[i]:idx[i+1]]
}

func rlsFinding(rule string, sev engine.Severity, loc engine.Location, title, risk, solution string) engine.Finding {
	return engine.Finding{
		ID:       fmt.Sprintf("%s|%s|%s", Tool, rule, loc),
		Tool:     Tool,
		RuleID:   rule,
		Title:    title,
		Risk:     risk,
		Solution: solution,
		Severity: sev,
		Category: engine.CategorySecurity,
		Location: loc,
		CWE:      []string{"CWE-284"},
	}
}
