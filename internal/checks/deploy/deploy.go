// Package deploy holds the built-in deploy-readiness checks of `shipwise scan`: Dockerfile
// hygiene, .env handling, undocumented environment variables and a health-endpoint hint. They
// read files only (never run project code, never call git) and need no external tool.
package deploy

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/srcwalk"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Tool is the Finding.Tool of these checks.
const Tool = "deploy"

const (
	RuleEnvCommitted     = "deploy/env-committed"
	RuleEnvExampleAbsent = "deploy/env-example-missing"
	RuleEnvUndocumented  = "deploy/env-undocumented"
	RuleNoHealthEndpoint = "deploy/no-health-endpoint"
)

// Check is the deploy scanner.
type Check struct{}

// New returns the deploy check.
func New() *Check { return &Check{} }

func (*Check) Name() string { return Tool }

// Applies: JavaScript and Python projects (they read environment variables and ship as services)
// and any folder with a Dockerfile in its root. A project with neither has nothing for these
// checks to look at, and is not listed rather than reported as a pass.
func (*Check) Applies(p engine.Project) bool {
	for _, l := range p.Languages {
		if l == "javascript" || l == "python" {
			return true
		}
	}
	entries, err := os.ReadDir(p.Root)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if isDockerfile(e.Name()) {
			return true
		}
	}
	return false
}

func (c *Check) Scan(ctx context.Context, p engine.Project) engine.Result {
	res := engine.Result{Tool: c.Name(), Categories: []engine.Category{engine.CategoryDeploy}}
	root, err := filepath.Abs(p.Root)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot resolve project root: %v", err)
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
	res.Findings = checkFiles(walk.Files, p.Frameworks)
	res.Status = engine.StatusPass
	if len(res.Findings) > 0 {
		res.Status = engine.StatusFail
	}
	// Files left out (too big, symlinks, unreadable) are stated, so a pass never hides a gap.
	if len(walk.Notes) > 0 {
		res.Reason = "not read: " + strings.Join(walk.Notes, "; ")
	}
	return res
}

func wanted(name string) bool {
	l := strings.ToLower(name)
	return srcwalk.IsSource(name) || isDockerfile(name) || l == ".dockerignore" || l == ".gitignore" ||
		envFileKind(name) != "" || strings.HasPrefix(l, "readme")
}

func isDockerfile(name string) bool {
	l := strings.ToLower(name)
	return l == "dockerfile" || strings.HasPrefix(l, "dockerfile.") || strings.HasSuffix(l, ".dockerfile")
}

// checkFiles runs every deploy rule over the collected files.
func checkFiles(files []srcwalk.File, frameworks []string) []engine.Finding {
	byRel := map[string]string{}
	gitignores := map[string]string{}
	var dockerfiles, envFiles, templates, readmes, sources []srcwalk.File
	for _, f := range files {
		byRel[f.Rel] = string(f.Data)
		base := path.Base(f.Rel)
		switch {
		case strings.EqualFold(base, ".gitignore"):
			dir := path.Dir(f.Rel)
			if dir == "." {
				dir = ""
			}
			gitignores[dir] = string(f.Data)
		case isDockerfile(base):
			dockerfiles = append(dockerfiles, f)
		case envFileKind(base) == "secret":
			envFiles = append(envFiles, f)
		case envFileKind(base) == "template":
			templates = append(templates, f)
		case strings.HasPrefix(strings.ToLower(base), "readme"):
			readmes = append(readmes, f)
		case srcwalk.IsSource(base):
			sources = append(sources, f)
		}
	}
	var out []engine.Finding

	// Dockerfiles.
	for _, f := range dockerfiles {
		dir := path.Dir(f.Rel)
		_, local := byRel[path.Join(dir, ".dockerignore")]
		_, root := byRel[".dockerignore"]
		out = append(out, checkDockerfile(f.Rel, string(f.Data), local || root)...)
	}

	// .env files that git would pick up.
	ign := newGitIgnore(gitignores)
	for _, f := range envFiles {
		assigned := parseEnvFile(string(f.Data))
		if len(assigned) == 0 || ign.ignored(f.Rel) {
			continue
		}
		hasValue := false
		for _, a := range assigned {
			hasValue = hasValue || a.HasValue
		}
		if !hasValue {
			continue
		}
		out = append(out, finding(RuleEnvCommitted, engine.SeverityHigh, engine.CategorySecret, engine.Location{File: f.Rel, Line: assigned[0].Line},
			fmt.Sprintf("%s is not git-ignored, so it will be committed", f.Rel),
			"An env file normally holds real credentials. Once committed it stays in the git history, readable by everyone with access to the repository, even after the file is deleted.",
			"Add it to .gitignore (`.env*` plus `!.env.example`), remove it from the index (`git rm --cached`), and rotate any value that was ever committed.", "CWE-540"))
	}

	// Environment variables the code reads, against what is documented.
	var reads []envRead
	for _, f := range sources {
		if testFile(f.Rel) {
			continue
		}
		if srcwalk.Lang(f.Rel) == "js" {
			reads = append(reads, readsJS(f.Rel, lex.JS(string(f.Data)))...)
		} else {
			reads = append(reads, readsPy(f.Rel, lex.Py(string(f.Data)))...)
		}
	}
	reads = distinctReads(reads)
	out = append(out, checkEnvDocs(reads, envFiles, templates, readmes)...)

	// Health endpoint hint, for web apps only.
	out = append(out, checkHealth(sources, frameworks)...)

	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Location, out[j].Location
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return out
}

// checkEnvDocs: reads is the distinct configuration variables the code reads.
func checkEnvDocs(reads []envRead, envFiles, templates, readmes []srcwalk.File) []engine.Finding {
	if len(reads) == 0 && len(envFiles) == 0 {
		return nil
	}
	if len(templates) == 0 {
		loc := engine.Location{File: ".env.example"}
		what := "the environment variables the project uses"
		if len(reads) > 0 {
			loc = engine.Location{File: reads[0].File, Line: reads[0].Line}
			what = fmt.Sprintf("the %d environment variable(s) the code reads (%s)", len(reads), names(reads, 5))
		} else if len(envFiles) > 0 {
			loc = engine.Location{File: envFiles[0].Rel}
		}
		return []engine.Finding{finding(RuleEnvExampleAbsent, engine.SeverityLow, engine.CategoryDeploy, loc,
			"No .env.example documents "+what,
			"Whoever deploys this project (a teammate, a CI job, you in six months) has to read the code to find out which variables to set, and a missing one fails at run time.",
			"Add a .env.example listing every variable with a placeholder value and a comment; commit it (and keep the real .env out of git).", "CWE-1188")}
	}
	documented := map[string]bool{}
	for _, t := range templates {
		for _, a := range parseEnvFile(string(t.Data)) {
			documented[a.Name] = true
		}
	}
	var readme strings.Builder
	for _, r := range readmes {
		readme.Write(r.Data)
		readme.WriteByte('\n')
	}
	var missing []envRead
	for _, r := range reads {
		if !documented[r.Name] && !containsWord(readme.String(), r.Name) {
			missing = append(missing, r)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return []engine.Finding{finding(RuleEnvUndocumented, engine.SeverityLow, engine.CategoryDeploy, engine.Location{File: missing[0].File, Line: missing[0].Line},
		fmt.Sprintf("%d environment variable(s) are read in code but not documented: %s", len(missing), names(missing, 8)),
		"A variable that is not in .env.example or the README is easy to miss on deploy, and the app then fails or silently uses a default.",
		"Add each variable to .env.example (placeholder value plus a comment) or document it in the README.", "CWE-1188")}
}

func names(reads []envRead, limit int) string {
	var n []string
	for i, r := range reads {
		if i == limit {
			n = append(n, fmt.Sprintf("and %d more", len(reads)-limit))
			break
		}
		n = append(n, r.Name)
	}
	return strings.Join(n, ", ")
}

// containsWord reports name as a whole word in text (so PORT does not match SUPPORT).
func containsWord(text, name string) bool {
	for i := 0; ; {
		j := strings.Index(text[i:], name)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(name)
		before := start == 0 || !isWordByte(text[start-1])
		after := end == len(text) || !isWordByte(text[end])
		if before && after {
			return true
		}
		i = end
	}
}

func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// --- health endpoint hint ---------------------------------------------------------------------------

var healthPaths = map[string]bool{
	"/health": true, "/healthz": true, "/healthcheck": true, "/health-check": true, "/_health": true,
	"/ready": true, "/readyz": true, "/live": true, "/livez": true, "/ping": true, "/status": true,
	"/api/health": true, "/api/healthz": true, "/api/ping": true, "/api/status": true, "/up": true,
}

// checkHealth: for a web app, one hint when no route path looks like a health or readiness probe.
// A hint, not a verdict: probes can be defined outside the code (a platform-level TCP check).
func checkHealth(sources []srcwalk.File, frameworks []string) []engine.Finding {
	appFile, appLine := "", 0
	for _, f := range sources {
		if testFile(f.Rel) {
			continue
		}
		var toks []lex.Tok
		if srcwalk.Lang(f.Rel) == "js" {
			toks = lex.JS(string(f.Data))
		} else {
			toks = lex.Py(string(f.Data))
		}
		for i, t := range toks {
			if t.Kind == lex.Str && healthPaths[strings.ToLower(strings.TrimRight(t.Text, "/"))] {
				return nil
			}
			if appFile == "" && i+1 < len(toks) && toks[i+1].IsPunct("(") && t.Kind == lex.Ident &&
				(t.Text == "express" && srcwalk.Lang(f.Rel) == "js" || (t.Text == "Flask" || t.Text == "FastAPI") && srcwalk.Lang(f.Rel) == "py") {
				appFile, appLine = f.Rel, t.Line
			}
		}
	}
	if appFile == "" {
		return nil // no web app found: nothing to hint about
	}
	return []engine.Finding{finding(RuleNoHealthEndpoint, engine.SeverityLow, engine.CategoryDeploy, engine.Location{File: appFile, Line: appLine},
		"No health endpoint found (hint)",
		"Load balancers and orchestrators need a cheap URL to ask whether the app is alive and ready; without one they can only watch the process, so a hung app keeps receiving traffic. (Heuristic: it only looks for routes named /health, /healthz, /ready, /ping, …)",
		"Add a /health route that returns 200 once the app (and its database) is ready, and point the platform's probe at it.", "CWE-693")}
}

// --- findings ---------------------------------------------------------------------------------------

func finding(rule string, sev engine.Severity, cat engine.Category, loc engine.Location, title, risk, solution, cwe string) engine.Finding {
	return engine.Finding{
		ID: fmt.Sprintf("%s|%s|%s", Tool, rule, loc), Tool: Tool, RuleID: rule,
		Title: title, Risk: risk, Solution: solution, Severity: sev, Category: cat, Location: loc,
		CWE: []string{cwe},
	}
}
