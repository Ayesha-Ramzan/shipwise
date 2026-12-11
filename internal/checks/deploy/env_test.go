package deploy

import (
	"slices"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"
)

func TestGitIgnore(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		path  string
		want  bool
	}{
		{"plain name", map[string]string{"": ".env\n"}, ".env", true},
		{"matches at depth", map[string]string{"": ".env\n"}, "apps/api/.env", true},
		{"anchored", map[string]string{"": "/.env\n"}, "apps/api/.env", false},
		{"anchored root file", map[string]string{"": "/.env\n"}, ".env", true},
		{"star suffix", map[string]string{"": ".env*\n"}, ".env.production", true},
		{"star prefix", map[string]string{"": "*.env\n"}, "prod.env", true},
		{"negation re-includes", map[string]string{"": ".env*\n!.env.example\n"}, ".env.example", false},
		{"negation keeps others ignored", map[string]string{"": ".env*\n!.env.example\n"}, ".env.local", true},
		{"later rule wins", map[string]string{"": "!.env\n.env\n"}, ".env", true},
		{"comment and blank lines", map[string]string{"": "# .env\n\n   \n"}, ".env", false},
		{"escaped hash", map[string]string{"": "\\#file\n"}, "#file", true},
		{"directory pattern ignores its files", map[string]string{"": "secrets/\n"}, "secrets/.env", true},
		{"directory pattern does not match a file", map[string]string{"": "secrets/\n"}, "secrets", false},
		{"file inside an ignored folder stays ignored despite negation", map[string]string{"": "secrets/\n!secrets/.env\n"}, "secrets/.env", true},
		{"path with slash is anchored", map[string]string{"": "config/.env\n"}, "config/.env", true},
		{"path with slash not at depth", map[string]string{"": "config/.env\n"}, "x/config/.env", false},
		{"double star prefix", map[string]string{"": "**/.env\n"}, "a/b/.env", true},
		{"double star middle", map[string]string{"": "a/**/.env\n"}, "a/x/y/.env", true},
		{"double star middle, zero folders", map[string]string{"": "a/**/.env\n"}, "a/.env", true},
		{"question mark", map[string]string{"": ".en?\n"}, ".env", true},
		{"character class", map[string]string{"": ".env.[pl]*\n"}, ".env.local", true},
		{"nested gitignore", map[string]string{"apps/api": ".env\n"}, "apps/api/.env", true},
		{"nested gitignore only covers its folder", map[string]string{"apps/api": ".env\n"}, "apps/web/.env", false},
		{"nested negation overrides root", map[string]string{"": ".env\n", "apps/api": "!.env\n"}, "apps/api/.env", false},
		{"trailing spaces are ignored", map[string]string{"": ".env   \n"}, ".env", true},
		{"windows line endings", map[string]string{"": ".env\r\nnode_modules\r\n"}, ".env", true},
		{"no gitignore", map[string]string{}, ".env", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := newGitIgnore(tc.files).ignored(tc.path); got != tc.want {
				t.Fatalf("ignored(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestEnvFileKind(t *testing.T) {
	cases := map[string]string{
		".env": "secret", ".env.local": "secret", ".env.production": "secret", ".env.development.local": "secret", "prod.env": "",
		".env.example": "template", ".env.sample": "template", ".env.template": "template", ".env.dist": "template",
		"example.env": "template", "sample.env": "template", ".env.test": "", "app.env.test": "",
		"env.js": "", "environment": "", ".envrc": "",
	}
	for name, want := range cases {
		if got := envFileKind(name); got != want {
			t.Errorf("envFileKind(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestParseEnvFile(t *testing.T) {
	got := parseEnvFile("# c\n\nA=1\nexport B = \"two\"\nC=\nbad line\n  D='x'  \r\nlower_ok=1\n")
	var names []string
	for _, a := range got {
		names = append(names, a.Name)
	}
	if want := []string{"A", "B", "C", "D", "lower_ok"}; !slices.Equal(names, want) {
		t.Fatalf("names = %v", names)
	}
	if got[1].Value != "two" || !got[1].HasValue || got[2].HasValue || got[2].Line != 5 {
		t.Errorf("assignments = %+v", got)
	}
}

func names2(rs []envRead) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Name)
	}
	return out
}

func TestReadsJS(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string
	}{
		{"dot", `const a = process.env.DB_URL; const b = process.env.PORT;`, []string{"DB_URL", "PORT"}},
		{"bracket", `process.env["API_KEY"]; process.env['X_Y'];`, []string{"API_KEY", "X_Y"}},
		{"computed is skipped, a constant template is a read", `process.env[name]; process.env[` + "`A`" + `]; process.env[` + "`P_${x}`" + `];`, []string{"A"}},
		{"destructure", `const { A, B: renamed, C = "d", ...rest } = process.env;`, []string{"A", "B", "C"}},
		{"import meta", `const u = import.meta.env.VITE_API_URL;`, []string{"VITE_API_URL"}},
		{"comment and string", "// process.env.NOPE\nconst s = 'process.env.NOPE2'; /* process.env.NOPE3 */", nil},
		{"template expression", "const s = `x ${process.env.IN_TEMPLATE}`;", []string{"IN_TEMPLATE"}},
		{"no env", `const env = {}; env.A; process.exit(1)`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := names2(readsJS("f.js", lex.JS(tc.src))); !slices.Equal(got, tc.want) {
				t.Fatalf("reads = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReadsPy(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string
	}{
		{"environ index", "import os\nx = os.environ['DB_URL']\n", []string{"DB_URL"}},
		{"environ get", "os.environ.get('A', 'd')\nos.environ.get(\"B\")", []string{"A", "B"}},
		{"getenv", "os.getenv('KEY')", []string{"KEY"}},
		{"bare names after from import", "from os import environ, getenv\nenviron['A']\ngetenv('B')\nenviron.get('C')", []string{"A", "B", "C"}},
		{"computed is skipped", "os.environ[name]\nos.getenv(name)", nil},
		{"comment and docstring", "# os.getenv('NOPE')\n\"\"\"os.environ['NOPE2']\"\"\"", nil},
		{"other getenv", "settings.getenv", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := names2(readsPy("f.py", lex.Py(tc.src))); !slices.Equal(got, tc.want) {
				t.Fatalf("reads = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDistinctReadsAndAmbient(t *testing.T) {
	in := []envRead{{"B", "b.js", 2}, {"A", "a.js", 9}, {"A", "a.js", 1}, {"PATH", "a.js", 3}, {"NODE_ENV", "a.js", 4},
		{"npm_package_version", "a.js", 5}, {"LC_ALL", "a.js", 6}, {"GITHUB_TOKEN", "a.js", 7}, {"bad name", "a.js", 8}, {"PORT", "a.js", 9}}
	got := distinctReads(in)
	if want := []string{"A", "B"}; !slices.Equal(names2(got), want) || got[0].Line != 1 {
		t.Fatalf("reads = %+v", got)
	}
}

func TestTestFile(t *testing.T) {
	for rel, want := range map[string]bool{
		"src/app.js": false, "src/app.test.js": true, "src/app.spec.ts": true, "tests/a.py": true, "pkg/test_db.py": true,
		"pkg/db_test.py": true, "conftest.py": true, "src/__tests__/a.js": true, "e2e/a.js": true, "src/latest/a.js": false, "contest.py": false,
	} {
		if got := testFile(rel); got != want {
			t.Errorf("testFile(%q) = %v, want %v", rel, got, want)
		}
	}
}
