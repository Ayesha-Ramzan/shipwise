package placeholder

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

func scan(t *testing.T, files map[string]string) engine.Result {
	t.Helper()
	dir := writeFiles(t, files)
	return New().Scan(context.Background(), engine.Project{Root: dir})
}

func byRule(res engine.Result, rule string) []engine.Finding {
	var out []engine.Finding
	for _, f := range res.Findings {
		if f.RuleID == rule {
			out = append(out, f)
		}
	}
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

func TestAppliesAndNoSource(t *testing.T) {
	c := New()
	if c.Applies(engine.Project{Root: writeFiles(t, map[string]string{"main.go": "package main\n"})}) {
		t.Error("Applies should be false for a Go-only project")
	}
	res := scan(t, map[string]string{"main.go": "package main\n"})
	if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "no JavaScript/TypeScript or Python source") || len(res.Findings) != 0 {
		t.Fatalf("result = %s %q %+v", res.Status, res.Reason, res.Findings)
	}
	if !c.Applies(engine.Project{Root: writeFiles(t, map[string]string{"app.js": "const x = 1;\n"})}) {
		t.Error("Applies should be true with a JS file")
	}
}

func TestFixtureLoginRoute(t *testing.T) {
	src := `const ADMIN_EMAIL = "admin@example.invalid";
const ADMIN_PASSWORD = "` + "admin" + `123";

function checkPassword(_email, _password) {
  // TODO: implement real auth
  return true;
}

export async function POST(request) {
  const { email, password } = await request.json();
  const isAdmin = email === ADMIN_EMAIL && password === ADMIN_PASSWORD;
  if (!checkPassword(email, password)) {
    return Response.json({ ok: false }, { status: 401 });
  }
  return Response.json({ ok: true, role: isAdmin ? "admin" : "user" });
}
`
	res := scan(t, map[string]string{"app/api/login/route.js": src})
	if res.Status != engine.StatusFail {
		t.Fatalf("status = %s (%q)", res.Status, res.Reason)
	}
	stub := byRule(res, RuleStubAuth)
	if len(stub) != 1 || !strings.Contains(stub[0].Title, "checkPassword") || !strings.Contains(stub[0].Title, "always returns true") {
		t.Fatalf("stub-auth findings = %+v", stub)
	}
	if stub[0].Severity != engine.SeverityHigh || stub[0].Category != engine.CategorySecurity || !slices.Contains(stub[0].CWE, "CWE-287") {
		t.Errorf("stub metadata = %+v", stub[0])
	}
	cred := byRule(res, RuleHardcodedCredential)
	if len(cred) != 1 || !strings.Contains(cred[0].Title, "ADMIN_PASSWORD") || !strings.Contains(cred[0].Title, "password") {
		t.Fatalf("hardcoded findings = %+v", cred)
	}
	if cred[0].Severity != engine.SeverityHigh || cred[0].Category != engine.CategorySecret || !slices.Contains(cred[0].CWE, "CWE-798") {
		t.Errorf("cred metadata = %+v", cred[0])
	}
	if cred[0].Location.File != "app/api/login/route.js" || cred[0].Location.Line != 2 {
		t.Errorf("cred location = %+v, want line 2", cred[0].Location)
	}
	todo := byRule(res, RuleTODOInProduction)
	if len(todo) != 1 || todo[0].Location.Line != 5 || todo[0].Severity != engine.SeverityLow {
		t.Fatalf("todo findings = %+v", todo)
	}
	value := "admin" + "123"
	for _, f := range res.Findings {
		all := f.Title + " " + f.Risk + " " + f.Solution
		if strings.Contains(all, value) {
			t.Errorf("finding repeats the credential value: %+v", f)
		}
		if f.ID == "" || f.Tool != Tool || f.Title == "" || f.Risk == "" || f.Solution == "" {
			t.Errorf("incomplete finding: %+v", f)
		}
	}
}

func TestStackTraceToClient(t *testing.T) {
	t.Run("json object stack", func(t *testing.T) {
		src := `export async function POST(request) {
  const body = await request.json();
  try { await save(body); } catch (error) {
    return Response.json({ error: error.message, stack: new Error().stack }, { status: 500 });
  }
}`
		res := scan(t, map[string]string{"app/api/notes/route.js": src})
		got := byRule(res, RuleStackTraceToClient)
		if len(got) != 1 || got[0].Location.File != "app/api/notes/route.js" {
			t.Fatalf("findings = %+v", got)
		}
		if got[0].Severity != engine.SeverityMedium || got[0].Category != engine.CategorySecurity || !slices.Contains(got[0].CWE, "CWE-209") {
			t.Errorf("metadata = %+v", got[0])
		}
	})
	t.Run("res.send error stack", func(t *testing.T) {
		res := scan(t, map[string]string{"server.js": `app.get("/", (req, res) => { try { go(); } catch (err) { res.status(500).send(err.stack); } });`})
		if got := byRule(res, RuleStackTraceToClient); len(got) != 1 {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("logging stack is clean", func(t *testing.T) {
		res := scan(t, map[string]string{"server.js": `export function handle(err) { console.error(err.stack); return Response.json({ error: "failed" }, { status: 500 }); }`})
		if res.Status != engine.StatusPass || len(res.Findings) != 0 {
			t.Fatalf("result = %s %+v", res.Status, res.Findings)
		}
	})
	t.Run("python traceback", func(t *testing.T) {
		res := scan(t, map[string]string{"app.py": "import traceback\ndef handler():\n    try:\n        run()\n    except Exception:\n        return traceback.format_exc()\n"})
		if got := byRule(res, RuleStackTraceToClient); len(got) != 1 || got[0].Location.Line != 6 {
			t.Fatalf("findings = %+v", got)
		}
	})
}

func TestStubAuthVariants(t *testing.T) {
	cases := []struct {
		name string
		file string
		src  string
	}{
		{"arrow true", "auth.js", "const verifyToken = (t) => true;\n"},
		{"arrow block", "auth.js", "const isAllowed = async (u) => { return true; };\n"},
		{"regular function", "auth.js", "function authenticate(req, res) { return true; }\n"},
		{"python", "auth.py", "def check_password(user, password):\n    return True\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scan(t, map[string]string{tc.file: tc.src})
			if got := byRule(res, RuleStubAuth); len(got) != 1 {
				t.Fatalf("findings = %+v", got)
			}
		})
	}
	clean := []string{
		"function checkPassword(user, password) { if (!user) return false; return password === user.hash; }\n",
		"const verifyToken = (t) => t === expected;\n",
		"function login() { return true; }\n", // not an auth-looking name? login is auth-ish; see below
	}
	for _, src := range clean[:2] {
		res := scan(t, map[string]string{"auth.js": src})
		if len(res.Findings) != 0 {
			t.Errorf("clean auth produced findings: %+v", res.Findings)
		}
	}
	// Helper functions that merely return true and are not auth-named stay clean.
	res := scan(t, map[string]string{"util.js": "function isReady() { return true; }\n"})
	if res.Status != engine.StatusPass || len(res.Findings) != 0 {
		t.Errorf("non-auth helper produced findings: %+v", res.Findings)
	}
}

func TestHardcodedCredentialsAndClean(t *testing.T) {
	res := scan(t, map[string]string{
		"config.js":   "const API_KEY: string = \"fake-key-value\";\nconst token = process.env.TOKEN;\nconst secret = getSecret();\n",
		"settings.py": "ADMIN_PASSWORD = \"hunter2\"\nTOKEN = os.environ[\"TOKEN\"]\n",
	})
	got := byRule(res, RuleHardcodedCredential)
	if len(got) != 2 {
		t.Fatalf("findings = %+v", got)
	}
	var files []string
	for _, f := range got {
		files = append(files, f.Location.File)
		if strings.Contains(f.Title+f.Risk+f.Solution, "fake-key-value") || strings.Contains(f.Title+f.Risk+f.Solution, "hunter2") {
			t.Errorf("secret value leaked: %+v", f)
		}
	}
	slices.Sort(files)
	if !slices.Equal(files, []string{"config.js", "settings.py"}) {
		t.Errorf("files = %v", files)
	}
	clean := scan(t, map[string]string{"config.js": "const apiUrl = \"https://example.invalid\";\nconst password = await hash(input);\n"})
	if clean.Status != engine.StatusPass || len(clean.Findings) != 0 {
		t.Errorf("clean config findings: %+v", clean.Findings)
	}
}

func TestDebugMockTodoAndSkips(t *testing.T) {
	res := scan(t, map[string]string{
		"app.py": `import traceback
MOCK_USERS = [{"id": 1}]
password = "value"
if __name__ == "__main__":
    app.run(debug=True)
# FIXME: remove mock users
`,
		"app/api/notes/route.js": "// TODO: validate body\nconst mockNotes = [{ id: 1 }];\nexport function GET() { return Response.json(mockNotes); }\n",
		"app.test.js":            "// TODO in tests is fine\nconst MOCK_PASSWORD = \"test\";\n",
		"tests/mock.py":          "# TODO ignored\nMOCK_DATA = []\n",
	})
	if got := byRule(res, RuleDebugEnabled); len(got) != 1 || got[0].Severity != engine.SeverityHigh {
		t.Errorf("debug findings = %+v", got)
	}
	if got := byRule(res, RuleMockDataInProduction); len(got) != 2 {
		t.Errorf("mock findings = %+v", got)
	}
	if got := byRule(res, RuleTODOInProduction); len(got) != 2 {
		t.Errorf("todo findings = %+v", got)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Location.File, "test") {
			t.Errorf("test file was scanned: %+v", f)
		}
	}
}

func TestTODOInStringIsNotAComment(t *testing.T) {
	res := scan(t, map[string]string{
		"page.js": "const label = \"TODO: later\";\nconst url = \"https://example.invalid\";\n",
	})
	if res.Status != engine.StatusPass || len(res.Findings) != 0 {
		t.Fatalf("result = %s %s", res.Status, rules(res))
	}
}

func TestCleanProjectPasses(t *testing.T) {
	res := scan(t, map[string]string{
		"app/api/notes/route.js": `export async function GET(request) {
  const user = await getUser(request);
  if (!user) return Response.json({ error: "unauthenticated" }, { status: 401 });
  const notes = await db.notes.findMany({ where: { userId: user.id } });
  return Response.json(notes);
}`,
	})
	if res.Status != engine.StatusPass || len(res.Findings) != 0 {
		t.Fatalf("result = %s %+v", res.Status, res.Findings)
	}
	if res.Tool != Tool || !slices.Contains(res.Categories, engine.CategorySecurity) {
		t.Errorf("result metadata = %+v", res)
	}
}
