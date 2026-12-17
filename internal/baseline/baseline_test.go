package baseline

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/crosslayer"
)

func TestNextPage(t *testing.T) {
	cases := []struct {
		rel  string
		path string
		ok   bool
	}{
		{"app/page.jsx", "/", true},
		{"app/notes/page.tsx", "/notes", true},
		{"src/app/(shop)/notes/[id]/page.jsx", "/notes/:", true},
		{"app/settings/[[...tab]]/page.ts", "/settings/:*", true},
		{"app/files/[...path]/page.js", "/files/:+", true},
		{"app/_private/page.jsx", "", false},
		{"app/notes/page.test.tsx", "", false},
		{"pages/index.js", "/", true},
		{"pages/about.jsx", "/about", true},
		{"pages/blog/[slug].tsx", "/blog/:", true},
		{"src/pages/blog/[...slug].tsx", "/blog/:+", true},
		{"pages/api/notes.js", "", false},
		{"pages/_app.js", "", false},
		{"pages/_document.tsx", "", false},
		{"pages/404.js", "", false},
		{"pages/app/page.jsx", "/app/page", true},
		{"app/pages/page.jsx", "/pages", true},
		{"components/Button.tsx", "", false},
	}
	for _, c := range cases {
		got, ok := nextPage(c.rel)
		if ok != c.ok || got != c.path {
			t.Errorf("nextPage(%q) = %q, %v; want %q, %v", c.rel, got, ok, c.path, c.ok)
		}
	}
}

func TestDiscover(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"app.js":                      "const app = express();\napp.get(\"/api/health\", h);\n",
		"app/page.jsx":                "export default function Home() { return null; }\n",
		"app/notes/[id]/page.jsx":     "export default function Note() { return null; }\n",
		"app/api/notes/route.js":      "export async function GET() {}\n",
		"pages/api/legacy.js":         "export default function h() {}\n",
		"app/api/notes/route.test.js": "app.get(\"/api/ignored\", h);\n",
	}
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d, err := Discover(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	var routes []string
	for _, r := range d.Routes {
		routes = append(routes, r.Method+" "+r.Path+" "+r.File)
	}
	wantRoutes := []string{
		"GET /api/health app.js",
		"GET /api/notes app/api/notes/route.js",
		"ALL /api/legacy pages/api/legacy.js",
	}
	slices.Sort(routes)
	slices.Sort(wantRoutes)
	if !slices.Equal(routes, wantRoutes) {
		t.Fatalf("routes = %v, want %v", routes, wantRoutes)
	}
	var pages []string
	for _, p := range d.Pages {
		pages = append(pages, p.Path+" "+p.File)
	}
	wantPages := []string{"/ app/page.jsx", "/notes/: app/notes/[id]/page.jsx"}
	if !slices.Equal(pages, wantPages) {
		t.Fatalf("pages = %v, want %v", pages, wantPages)
	}
}

func TestDiscoverEmpty(t *testing.T) {
	d, err := Discover(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if d.Routes == nil || d.Pages == nil || len(d.Routes) != 0 || len(d.Pages) != 0 {
		t.Fatalf("discovery = %+v, want empty non-nil lists", d)
	}
	joined := strings.Join(d.Notes, "|")
	if !strings.Contains(joined, "no backend routes found") || !strings.Contains(joined, "no frontend pages found") {
		t.Fatalf("notes = %q", d.Notes)
	}
}

func TestIsTestFile(t *testing.T) {
	cases := map[string]bool{
		"calc_test.go":             true,
		"pkg/calc_test.go":         true,
		"test_app.py":              true,
		"tests/helpers.py":         true,
		"app_test.py":              true,
		"notes.test.js":            true,
		"components/Card.spec.tsx": true,
		"__tests__/home.js":        true,
		"e2e/login.cy.ts":          true,
		"src/notes.ts":             false,
		"tests/config.json":        false,
		"app.js":                   false,
		"pages/api/notes.js":       false,
	}
	for rel, want := range cases {
		if got := IsTestFile(rel); got != want {
			t.Errorf("IsTestFile(%q) = %v, want %v", rel, got, want)
		}
	}
}

func TestPrompt(t *testing.T) {
	d := Discovery{
		Routes: []crosslayer.Route{{Method: "GET", Path: "/api/health", File: "app.js", Line: 2}},
		Pages:  []Page{{Path: "/notes/:", File: "app/notes/[id]/page.jsx"}},
	}
	p := Prompt(d)
	for _, want := range []string{
		"GET /api/health (app.js:2)", "/notes/: (app/notes/[id]/page.jsx)",
		"Write test files only", "only its scripts.test value", "Do not install packages",
		"do not use the network", "do not skip tests", "only if every test runs and passes",
		"in-process test", "documented response", "validation contract was unclear",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt lacks %q:\n%s", want, p)
		}
	}
	// The prompt stays bounded: extra routes are counted, not listed.
	var many []crosslayer.Route
	for i := 0; i < maxPromptItems+7; i++ {
		many = append(many, crosslayer.Route{Method: "GET", Path: "/r" + string(rune('a'+i%26)) + string(rune('a'+i/26))})
	}
	p = Prompt(Discovery{Routes: many})
	if !strings.Contains(p, "and 7 more not listed") || strings.Contains(p, many[maxPromptItems].Path) {
		t.Errorf("prompt did not cap the route list:\n%s", p)
	}
}

func TestValidatePackageJSON(t *testing.T) {
	base := `{"name":"x","scripts":{"build":"tsc"},"dependencies":{"a":"1"}}`
	cases := []struct {
		name    string
		old     string
		new     string
		wantErr string
	}{
		{
			name: "add scripts.test",
			old:  base,
			new:  `{"name":"x","scripts":{"build":"tsc","test":"node --test"},"dependencies":{"a":"1"}}`,
		},
		{
			name: "change scripts.test",
			old:  `{"scripts":{"test":"echo old"}}`,
			new:  `{"scripts":{"test":"node --test"}}`,
		},
		{
			name:    "change another field",
			old:     base,
			new:     `{"name":"y","scripts":{"build":"tsc","test":"node --test"},"dependencies":{"a":"1"}}`,
			wantErr: `"name"`,
		},
		{
			name:    "change dependencies",
			old:     base,
			new:     `{"name":"x","scripts":{"build":"tsc","test":"node --test"},"dependencies":{"a":"2"}}`,
			wantErr: `"dependencies"`,
		},
		{
			name:    "change another script",
			old:     base,
			new:     `{"name":"x","scripts":{"build":"vite","test":"node --test"},"dependencies":{"a":"1"}}`,
			wantErr: "scripts.build",
		},
		{
			name:    "remove another script",
			old:     base,
			new:     `{"name":"x","scripts":{"test":"node --test"},"dependencies":{"a":"1"}}`,
			wantErr: "-build",
		},
		{
			name:    "add another script",
			old:     base,
			new:     `{"name":"x","scripts":{"build":"tsc","test":"node --test","lint":"eslint"},"dependencies":{"a":"1"}}`,
			wantErr: "+lint",
		},
		{
			name:    "empty test script",
			old:     base,
			new:     `{"name":"x","scripts":{"build":"tsc","test":" "},"dependencies":{"a":"1"}}`,
			wantErr: "non-empty",
		},
		{
			name:    "add a top-level key",
			old:     base,
			new:     `{"name":"x","scripts":{"build":"tsc","test":"node --test"},"dependencies":{"a":"1"},"type":"module"}`,
			wantErr: "added or removed keys",
		},
		{
			name:    "formatting only",
			old:     `{"scripts":{"test":"node --test"}}`,
			new:     "{\n  \"scripts\": {\n    \"test\": \"node --test\"\n  }\n}\n",
			wantErr: "formatting-only",
		},
		{
			name:    "invalid JSON",
			old:     base,
			new:     `{"name":`,
			wantErr: "not a valid JSON object",
		},
		{
			name:    "no test script",
			old:     base,
			new:     `{"name":"x","scripts":{"build":"tsc"},"dependencies":{"a":"1"}}`,
			wantErr: "must set scripts.test",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ValidatePackageJSON([]byte(c.old), []byte(c.new))
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, c.wantErr)
			}
		})
	}
}

func TestAgents(t *testing.T) {
	wantNames := []string{"claude", "codex", "cursor", "gemini"}
	if got := AgentNames(); !slices.Equal(got, wantNames) {
		t.Fatalf("AgentNames = %v, want %v", got, wantNames)
	}
	if a, ok := LookupAgent("cursor"); !ok || a.Binary != "cursor-agent" {
		t.Fatalf("cursor agent = %+v, %v", a, ok)
	}
	if _, ok := LookupAgent("nope"); ok {
		t.Fatal("unknown agent found")
	}
	a, _ := LookupAgent("claude")
	argv := a.Argv("write tests")
	if !slices.Equal(argv, []string{"claude", "-p", "--permission-mode", "acceptEdits", "write tests"}) {
		t.Fatalf("argv = %v", argv)
	}
	look := func(bin string) (string, error) {
		if bin == "gemini" {
			return "/usr/bin/gemini", nil
		}
		return "", errors.New("missing")
	}
	got, ok := DetectAgent(look)
	if !ok || got.Name != "gemini" {
		t.Fatalf("DetectAgent = %+v, %v", got, ok)
	}
	if _, ok := DetectAgent(func(string) (string, error) { return "", errors.New("missing") }); ok {
		t.Fatal("DetectAgent found an agent on an empty PATH")
	}
}
