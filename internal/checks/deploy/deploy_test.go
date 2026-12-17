package deploy

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func project(t *testing.T, files map[string]string) string {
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
	return dir
}

func scan(t *testing.T, files map[string]string, langs, fws []string) engine.Result {
	t.Helper()
	dir := project(t, files)
	p := engine.Project{Root: dir, Languages: langs, Frameworks: fws}
	c := New()
	if !c.Applies(p) {
		t.Fatalf("Applies = false for %v %v", langs, slices.Sorted(func(yield func(string) bool) {
			for k := range files {
				if !yield(k) {
					return
				}
			}
		}))
	}
	return c.Scan(context.Background(), p)
}

func ruleSet(fs []engine.Finding) []string {
	seen := map[string]bool{}
	for _, f := range fs {
		seen[f.RuleID] = true
	}
	return slices.Sorted(func(yield func(string) bool) {
		for k := range seen {
			if !yield(k) {
				return
			}
		}
	})
}

const goodDockerfile = "FROM node:22.11-slim\nWORKDIR /app\nCOPY . .\nUSER node\nHEALTHCHECK CMD node healthcheck.js\nCMD [\"node\", \"app.js\"]\n"

func TestScanBadExpressProject(t *testing.T) {
	devSecret := "dev-" + "only-value"
	res := scan(t, map[string]string{
		"package.json": `{"name":"x","dependencies":{"express":"4.21.2"}}`,
		"app.js":       "const express = require('express');\nconst app = express();\napp.listen(process.env.PORT);\nconst db = process.env.DB_URL;\nconst s = process.env.SESSION_SECRET;\n",
		"Dockerfile":   "FROM node:latest\nCOPY . .\nENV SESSION_SECRET=" + devSecret + "\nCMD [\"node\", \"app.js\"]\n",
		".env":         "DB_URL=sqlite:///local.db\nSESSION_SECRET=" + devSecret + "\n",
	}, []string{"javascript"}, []string{"express"})
	want := []string{RuleDockerRoot, RuleDockerLatest, RuleDockerSecret, RuleDockerHealthcheck, RuleDockerIgnore,
		RuleEnvCommitted, RuleEnvExampleAbsent, RuleNoHealthEndpoint}
	slices.Sort(want)
	if got := ruleSet(res.Findings); !slices.Equal(got, want) {
		t.Fatalf("rules = %v, want %v", got, want)
	}
	if res.Status != engine.StatusFail || res.Tool != "deploy" || !slices.Contains(res.Categories, engine.CategoryDeploy) {
		t.Fatalf("result = %s %s %v", res.Status, res.Tool, res.Categories)
	}
	for _, f := range res.Findings {
		if f.Tool != Tool || f.Title == "" || f.Risk == "" || f.Solution == "" || f.Location.File == "" || len(f.CWE) == 0 {
			t.Errorf("incomplete finding %+v", f)
		}
		if strings.Contains(f.Title+f.Risk+f.Solution, devSecret) {
			t.Errorf("finding repeats a secret value: %+v", f)
		}
		if f.RuleID == RuleEnvCommitted && (f.Category != engine.CategorySecret || f.Severity != engine.SeverityHigh) {
			t.Errorf("env-committed = %+v", f)
		}
	}
}

func TestScanGoodProjectPasses(t *testing.T) {
	res := scan(t, map[string]string{
		"package.json":  `{"name":"x"}`,
		"app.js":        "const express = require('express');\nconst app = express();\napp.get('/healthz', (q, r) => r.send('ok'));\nconst db = process.env.DB_URL;\n",
		"Dockerfile":    goodDockerfile,
		".dockerignore": ".git\nnode_modules\n.env*\n",
		".gitignore":    "node_modules\n.env*\n!.env.example\n",
		".env":          "DB_URL=sqlite:///local.db\n",
		".env.example":  "DB_URL=postgres://localhost/app\n",
	}, []string{"javascript"}, []string{"express"})
	if res.Status != engine.StatusPass || len(res.Findings) != 0 || res.Reason != "" {
		t.Fatalf("result = %s %v reason %q", res.Status, ruleSet(res.Findings), res.Reason)
	}
}

func TestEnvDocumentation(t *testing.T) {
	base := map[string]string{
		"app.js":     "const a = process.env.DB_URL;\nconst b = process.env.CACHE_TTL;\nconst c = process.env.PORT;\n",
		".gitignore": ".env\n",
	}
	with := func(extra map[string]string) engine.Result {
		files := map[string]string{}
		for k, v := range base {
			files[k] = v
		}
		for k, v := range extra {
			files[k] = v
		}
		return scan(t, files, []string{"javascript"}, nil)
	}
	t.Run("no example at all", func(t *testing.T) {
		res := with(nil)
		if got := ruleSet(res.Findings); !slices.Equal(got, []string{RuleEnvExampleAbsent}) {
			t.Fatalf("rules = %v", got)
		}
		if f := res.Findings[0]; f.Location.File != "app.js" || f.Location.Line != 1 || !strings.Contains(f.Title, "DB_URL, CACHE_TTL") || strings.Contains(f.Title, "PORT") {
			t.Errorf("finding = %+v", f)
		}
	})
	t.Run("example misses a variable", func(t *testing.T) {
		res := with(map[string]string{".env.example": "DB_URL=x\n"})
		if got := ruleSet(res.Findings); !slices.Equal(got, []string{RuleEnvUndocumented}) || !strings.Contains(res.Findings[0].Title, "CACHE_TTL") || res.Findings[0].Location.Line != 2 {
			t.Fatalf("findings = %+v", res.Findings)
		}
	})
	t.Run("README documents it", func(t *testing.T) {
		res := with(map[string]string{".env.example": "DB_URL=x\n", "README.md": "Set CACHE_TTL (seconds).\n"})
		if len(res.Findings) != 0 {
			t.Fatalf("findings = %v", ruleSet(res.Findings))
		}
	})
	t.Run("README mention must be a whole word", func(t *testing.T) {
		res := with(map[string]string{".env.example": "DB_URL=x\n", "README.md": "MY_CACHE_TTL_X is unrelated\n"})
		if got := ruleSet(res.Findings); !slices.Equal(got, []string{RuleEnvUndocumented}) {
			t.Fatalf("rules = %v", got)
		}
	})
	t.Run("reads in test files are not deployment config", func(t *testing.T) {
		res := scan(t, map[string]string{"app.test.js": "process.env.ONLY_IN_TESTS;", "tests/a.py": "os.getenv('T')"}, []string{"javascript"}, nil)
		if len(res.Findings) != 0 {
			t.Fatalf("findings = %v", ruleSet(res.Findings))
		}
	})
	t.Run("reads in testdata fixtures are not deployment config", func(t *testing.T) {
		res := scan(t, map[string]string{"internal/x/testdata/rules/fixture.js": "process.env.ONLY_IN_FIXTURE;"}, []string{"javascript"}, nil)
		if len(res.Findings) != 0 {
			t.Fatalf("findings = %v", ruleSet(res.Findings))
		}
	})
	t.Run("many missing variables are summarised", func(t *testing.T) {
		var src strings.Builder
		for _, n := range []string{"A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9", "A10"} {
			src.WriteString("process.env." + n + ";\n")
		}
		res := scan(t, map[string]string{"app.js": src.String(), ".env.example": "OTHER=1\n"}, []string{"javascript"}, nil)
		if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "10 environment variable(s)") || !strings.Contains(res.Findings[0].Title, "and 2 more") {
			t.Fatalf("findings = %+v", res.Findings)
		}
	})
}

func TestEnvCommitted(t *testing.T) {
	value := "DB_URL=sqlite:///local.db\n"
	cases := []struct {
		name  string
		files map[string]string
		want  []string // files reported
	}{
		{"not ignored", map[string]string{".env": value}, []string{".env"}},
		{"ignored", map[string]string{".env": value, ".gitignore": ".env\n"}, nil},
		{"ignored by wildcard, example re-included", map[string]string{".env": value, ".env.example": value, ".gitignore": ".env*\n!.env.example\n"}, nil},
		{"production file not covered by .env", map[string]string{".env.production": value, ".gitignore": ".env\n"}, []string{".env.production"}},
		{"nested env", map[string]string{"api/.env": value, ".gitignore": "/.env\n"}, []string{"api/.env"}},
		{"nested env ignored at depth", map[string]string{"api/.env": value, ".gitignore": ".env\n"}, nil},
		{"only comments and empty values", map[string]string{".env": "# nothing yet\nKEY=\nOTHER=''\n"}, nil},
		{"test env is conventionally committed", map[string]string{".env.test": value}, nil},
		{"template is not a secret file", map[string]string{".env.example": value}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"app.js": "1;"}
			for k, v := range tc.files {
				files[k] = v
			}
			res := scan(t, files, []string{"javascript"}, nil)
			var got []string
			for _, f := range res.Findings {
				if f.RuleID == RuleEnvCommitted {
					got = append(got, f.Location.File)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("env-committed files = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHealthEndpointHint(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  string // file:line of the hint, "" for none
	}{
		{"express without health", map[string]string{"server.js": "const e = require('express');\nconst app = e();\nconst a2 = express();\n"}, "server.js:3"},
		{"flask without health", map[string]string{"app.py": "from flask import Flask\napp = Flask(__name__)\n"}, "app.py:2"},
		{"fastapi without health", map[string]string{"main.py": "app = FastAPI()\n"}, "main.py:1"},
		{"express with /health", map[string]string{"server.js": "const app = express();\napp.get('/health', h);\n"}, ""},
		{"health route in another file", map[string]string{"server.js": "const app = express();\n", "routes/ops.js": "r.get('/healthz/', h)"}, ""},
		{"flask with /api/health", map[string]string{"app.py": "app = Flask(__name__)\n@app.route('/api/health')\n"}, ""},
		{"a plain script is not a web app", map[string]string{"cli.js": "console.log(1)\n"}, ""},
		{"health text only in a comment does not count", map[string]string{"server.js": "// GET /health\nconst app = express();\n"}, "server.js:2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scan(t, tc.files, []string{"javascript"}, nil)
			var got string
			for _, f := range res.Findings {
				if f.RuleID == RuleNoHealthEndpoint {
					got = f.Location.String()
				}
			}
			if got != tc.want {
				t.Fatalf("hint at %q, want %q (%v)", got, tc.want, ruleSet(res.Findings))
			}
		})
	}
}

func TestApplies(t *testing.T) {
	c := New()
	cases := []struct {
		name  string
		files map[string]string
		langs []string
		want  bool
	}{
		{"javascript", nil, []string{"javascript"}, true},
		{"python", nil, []string{"python"}, true},
		{"go without a Dockerfile", map[string]string{"main.go": "package main"}, []string{"go"}, false},
		{"go with a Dockerfile", map[string]string{"main.go": "package main", "Dockerfile": "FROM golang:1.23"}, []string{"go"}, true},
		{"named Dockerfile", map[string]string{"Dockerfile.prod": "FROM x:1"}, nil, true},
		{"app.Dockerfile", map[string]string{"app.Dockerfile": "FROM x:1"}, nil, true},
		{"nothing", nil, nil, false},
	}
	for _, tc := range cases {
		dir := project(t, tc.files)
		if got := c.Applies(engine.Project{Root: dir, Languages: tc.langs}); got != tc.want {
			t.Errorf("%s: Applies = %v, want %v", tc.name, got, tc.want)
		}
	}
	if c.Applies(engine.Project{Root: filepath.Join(t.TempDir(), "missing")}) {
		t.Error("an unreadable root must not apply")
	}
}

func TestScanHonesty(t *testing.T) {
	// A file that is too big is not silently treated as clean: it is stated.
	res := scan(t, map[string]string{
		"app.js":     "1;",
		"big.js":     strings.Repeat("x", 1<<20+1),
		"Dockerfile": goodDockerfile, ".dockerignore": ".git\n",
	}, []string{"javascript"}, nil)
	if res.Status != engine.StatusPass || !strings.Contains(res.Reason, "big.js: not read, over 1 MiB") {
		t.Fatalf("result = %s reason %q findings %v", res.Status, res.Reason, ruleSet(res.Findings))
	}
	// An unreadable project is not_checked with a reason, never a pass.
	bad := New().Scan(context.Background(), engine.Project{Root: filepath.Join(t.TempDir(), "missing"), Languages: []string{"javascript"}})
	if bad.Status != engine.StatusNotChecked || bad.Reason == "" || len(bad.Findings) != 0 {
		t.Fatalf("missing root: %+v", bad)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := New().Scan(ctx, engine.Project{Root: t.TempDir(), Languages: []string{"javascript"}}); r.Status != engine.StatusNotChecked {
		t.Fatalf("cancelled scan: %+v", r)
	}
}

// Several Dockerfiles in a repository are each judged, with paths relative to the root.
func TestMultipleDockerfiles(t *testing.T) {
	res := scan(t, map[string]string{
		"Dockerfile":                 goodDockerfile,
		".dockerignore":              ".git\n",
		"services/api/Dockerfile":    "FROM node:latest\nUSER app\nHEALTHCHECK CMD x\n",
		"services/web/Dockerfile":    "FROM nginx:1.27\nUSER nginx\nHEALTHCHECK CMD x\n",
		"services/web/.dockerignore": "node_modules\n",
	}, []string{"javascript"}, nil)
	var got []string
	for _, f := range res.Findings {
		got = append(got, f.RuleID+"@"+f.Location.String())
	}
	slices.Sort(got)
	// The root .dockerignore also serves the sub-folders (a build usually runs from the root).
	if want := []string{RuleDockerLatest + "@services/api/Dockerfile:1"}; !slices.Equal(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
}
