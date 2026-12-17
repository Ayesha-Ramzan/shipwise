package clientsecret

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func writeFiles(t *testing.T, files map[string]string) string {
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

func scan(t *testing.T, files map[string]string, fws ...string) engine.Result {
	t.Helper()
	dir := writeFiles(t, files)
	return New().Scan(context.Background(), engine.Project{Root: dir, Frameworks: fws})
}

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

const nextPkg = `{"dependencies":{"next":"14.1.0"}}`

func TestIsSecretEnvName(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", true},
		{"NEXT_PUBLIC_OPENAI_API_KEY", true},
		{"NEXT_PUBLIC_STRIPE_SECRET_KEY", true},
		{"NEXT_PUBLIC_CLIENT_SECRET", true},
		{"VITE_STRIPE_SECRET", true},
		{"REACT_APP_ANTHROPIC_API_KEY", true},
		{"EXPO_PUBLIC_PRIVATE_KEY", true},
		{"NEXT_PUBLIC_DB_PASSWORD", true},
		{"NEXT_PUBLIC_MAPBOX_TOKEN", true},
		{"NEXT_PUBLIC_STRIPE_SK", true},
		{"NEXT_PUBLIC_SUPABASE_ANON_KEY", false},
		{"NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY", false},
		{"NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY", false},
		{"NEXT_PUBLIC_FIREBASE_PUBLIC_KEY", false},
		{"NEXT_PUBLIC_API_URL", false},
		{"VITE_PUBLIC_URL", false},
		{"REACT_APP_API_URL", false},
		{"EXPO_PUBLIC_APP_NAME", false},
		{"SUPABASE_SERVICE_ROLE_KEY", false},
		{"OPENAI_API_KEY", false},
	}
	for _, tc := range cases {
		if got := isSecretEnvName(tc.name); got != tc.want {
			t.Errorf("isSecretEnvName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAppliesAndNotChecked(t *testing.T) {
	c := New()
	cases := []struct {
		name  string
		files map[string]string
		fws   []string
		want  bool
	}{
		{"next dependency", map[string]string{"package.json": nextPkg}, nil, true},
		{"next framework", map[string]string{"package.json": `{"dependencies":{}}`}, []string{"nextjs"}, true},
		{"next config", map[string]string{"next.config.js": "module.exports = {}"}, nil, true},
		{"vite dependency", map[string]string{"package.json": `{"devDependencies":{"vite":"5.0.0"}}`}, nil, true},
		{"vite config", map[string]string{"vite.config.ts": "export default {}"}, nil, true},
		{"cra", map[string]string{"package.json": `{"dependencies":{"react-scripts":"5.0.1"}}`}, nil, true},
		{"expo", map[string]string{"package.json": `{"dependencies":{"expo":"51.0.0"}}`}, nil, true},
		{"plain react is not a known stack", map[string]string{"package.json": `{"dependencies":{"react":"18.2.0"}}`}, nil, false},
		{"go project", map[string]string{"go.mod": "module x"}, nil, false},
		{"empty", nil, nil, false},
	}
	for _, tc := range cases {
		dir := writeFiles(t, tc.files)
		p := engine.Project{Root: dir, Frameworks: tc.fws}
		if got := c.Applies(p); got != tc.want {
			t.Errorf("%s: Applies = %v, want %v", tc.name, got, tc.want)
		}
		res := c.Scan(context.Background(), p)
		if !tc.want {
			if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "no Next.js") || len(res.Findings) != 0 {
				t.Errorf("%s: absent stack must be not_checked with a reason, got %s %q findings %d", tc.name, res.Status, res.Reason, len(res.Findings))
			}
		}
	}
}

func TestPublicEnvSecretInEnvFiles(t *testing.T) {
	value := "fake-" + "value-not-a-real-key"
	res := scan(t, map[string]string{
		"package.json": nextPkg,
		".env.local": "# comment NEXT_PUBLIC_OPENAI_API_KEY=ignored\n" +
			"NEXT_PUBLIC_SUPABASE_URL=http://127.0.0.1:9\n" +
			"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=" + value + "\n" +
			"NEXT_PUBLIC_OPENAI_API_KEY=" + value + "\n" +
			"NEXT_PUBLIC_STRIPE_SECRET_KEY=" + value + "\n" +
			"NEXT_PUBLIC_SUPABASE_ANON_KEY=" + value + "\n" +
			"NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=" + value + "\n",
	})
	want := []string{
		RulePublicEnvSecret + "@.env.local:3",
		RulePublicEnvSecret + "@.env.local:4",
		RulePublicEnvSecret + "@.env.local:5",
	}
	if g := got(res); !slices.Equal(g, want) {
		t.Fatalf("findings = %v, want %v", g, want)
	}
	if res.Status != engine.StatusFail {
		t.Fatalf("status = %s", res.Status)
	}
	for _, f := range res.Findings {
		if f.Tool != Tool || f.Severity != engine.SeverityHigh || f.Category != engine.CategorySecret || f.Title == "" || f.Risk == "" || f.Solution == "" || len(f.CWE) == 0 || f.Location.Line == 0 {
			t.Errorf("incomplete finding %+v", f)
		}
		if strings.Contains(f.Title+f.Risk+f.Solution, value) {
			t.Errorf("finding repeats the secret value: %+v", f)
		}
		if !strings.Contains(f.Solution, "server") {
			t.Errorf("solution must say to move the value to the server: %+v", f)
		}
	}
}

func TestPublicEnvSecretReadsInCode(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []string
	}{
		{"process.env dot", `const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY;`, []string{RulePublicEnvSecret + "@app/page.js:1"}},
		{"process.env bracket", `const k = process.env["VITE_STRIPE_SECRET"];`, []string{RulePublicEnvSecret + "@app/page.js:1"}},
		{"import.meta.env", `const k = import.meta.env.VITE_STRIPE_SECRET;`, []string{RulePublicEnvSecret + "@app/page.js:1"}},
		{"destructuring", `const { NEXT_PUBLIC_DB_PASSWORD: pw } = process.env;`, []string{RulePublicEnvSecret + "@app/page.js:1"}},
		{"allowed anon key", `const k = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;`, nil},
		{"allowed publishable key", `const k = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;`, nil},
		{"plain url", `const k = process.env.NEXT_PUBLIC_API_URL;`, nil},
		{"string literal is not an env read", `const k = "process.env.NEXT_PUBLIC_OPENAI_API_KEY";`, nil},
		{"comment is not an env read", `// process.env.NEXT_PUBLIC_OPENAI_API_KEY`, nil},
		{"line number", "const a = 1;\nconst k = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n", []string{RulePublicEnvSecret + "@app/page.js:2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scan(t, map[string]string{
				"package.json": nextPkg,
				"app/page.js":  tc.src,
			})
			if g := got(res); !slices.Equal(g, tc.want) {
				t.Fatalf("findings = %v, want %v", g, tc.want)
			}
		})
	}
}

func TestLLMCallFromClient(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{
			"use client fetch openai",
			map[string]string{
				"package.json": nextPkg,
				"app/page.jsx": "\"use client\";\nexport default function P() {\n  return fetch(\"https://api.openai.com/v1/chat\", { method: \"POST\" });\n}\n",
			},
			[]string{RuleLLMFromClient + "@app/page.jsx:3"},
		},
		{
			"use client new anthropic",
			map[string]string{
				"package.json": nextPkg,
				"app/page.jsx": "'use client';\nconst c = new Anthropic({ apiKey: k });\n",
			},
			[]string{RuleLLMFromClient + "@app/page.jsx:2"},
		},
		{
			"use client new openai",
			map[string]string{
				"package.json": nextPkg,
				"app/page.jsx": "\"use client\";\nimport OpenAI from \"openai\";\nconst client = new OpenAI({ apiKey: k });\n",
			},
			[]string{RuleLLMFromClient + "@app/page.jsx:3"},
		},
		{
			"server file is not client code",
			map[string]string{
				"package.json":          nextPkg,
				"app/api/chat/route.js": "export async function POST() {\n  return fetch(\"https://api.openai.com/v1/chat\");\n}\n",
			},
			nil,
		},
		{
			"vite src file is client code",
			map[string]string{
				"package.json":  `{"devDependencies":{"vite":"5.0.0"}}`,
				"src/lib/ai.js": "const client = new OpenAI({ apiKey: k });\n",
			},
			[]string{RuleLLMFromClient + "@src/lib/ai.js:1"},
		},
		{
			"vite server file is not client code",
			map[string]string{
				"package.json":    `{"devDependencies":{"vite":"5.0.0"}}`,
				"server/proxy.js": "fetch(\"https://api.anthropic.com/v1/messages\");\n",
			},
			nil,
		},
		{
			"cra components file is client code",
			map[string]string{
				"package.json":       `{"dependencies":{"react-scripts":"5.0.1"}}`,
				"components/Chat.js": "fetch(\"https://api.anthropic.com/v1/messages\");\n",
			},
			[]string{RuleLLMFromClient + "@components/Chat.js:1"},
		},
		{
			"comment and plain code are clean",
			map[string]string{
				"package.json": nextPkg,
				"app/page.jsx": "\"use client\";\n// fetch(\"https://api.openai.com/v1/chat\")\nexport default function P() { return null; }\n",
			},
			nil,
		},
		{
			"directive after a comment still counts",
			map[string]string{
				"package.json": nextPkg,
				"app/page.jsx": "/* license */\n\"use client\";\nconst c = new Anthropic();\n",
			},
			[]string{RuleLLMFromClient + "@app/page.jsx:3"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scan(t, tc.files)
			if g := got(res); !slices.Equal(g, tc.want) {
				t.Fatalf("findings = %v, want %v", g, tc.want)
			}
			wantStatus := engine.StatusPass
			if len(tc.want) > 0 {
				wantStatus = engine.StatusFail
			}
			if res.Status != wantStatus && len(tc.want) > 0 {
				t.Fatalf("status = %s, want %s", res.Status, wantStatus)
			}
		})
	}
}

func TestDetectedStackWithNoFilesIsNotChecked(t *testing.T) {
	res := scan(t, map[string]string{"package.json": nextPkg})
	if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "no JavaScript/TypeScript source or .env file") {
		t.Fatalf("result = %s %q", res.Status, res.Reason)
	}
}

func TestCleanNextAppPasses(t *testing.T) {
	res := scan(t, map[string]string{
		"package.json": nextPkg,
		"app/page.jsx": "\"use client\";\nexport default function P() { return null; }\n",
		".env.local":   "NEXT_PUBLIC_SUPABASE_ANON_KEY=fake-anon-key\nNEXT_PUBLIC_API_URL=http://127.0.0.1:9\n",
	})
	if res.Status != engine.StatusPass || len(res.Findings) != 0 {
		t.Fatalf("result = %s %v", res.Status, got(res))
	}
	if res.Tool != Tool || !slices.Contains(res.Categories, engine.CategorySecret) {
		t.Fatalf("result metadata = %+v", res)
	}
}
