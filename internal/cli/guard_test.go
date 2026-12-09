package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/scanners"
)

// fakeSecret is the FAKE key planted in testdata/guard/configs/.mcp.json.
const fakeSecret = "FAKE_KEY_shipwise_fixture_9f3c2a7b41d84e06c5"

// osvStubGuard stands in for guard-osv: no database download, no network.
type osvStubGuard struct{}

func (osvStubGuard) Name() string                { return "guard-osv" }
func (osvStubGuard) Applies(engine.Project) bool { return true }
func (osvStubGuard) Scan(context.Context, engine.Project) engine.Result {
	return engine.Result{Tool: "guard-osv", Status: engine.StatusNotChecked, Reason: "stub: no lockfile"}
}

// testGuardDeps uses the real Guard semgrep wrapper with PATH tools off, so it reports
// not_checked exactly as on a machine without semgrep; OSV is stubbed.
func testGuardDeps(t *testing.T, home string) GuardDeps {
	t.Helper()
	t.Setenv("SHIPWISE_USE_PATH_TOOLS", "")
	return GuardDeps{
		FolderScanners: func() []engine.Scanner {
			return []engine.Scanner{scanners.NewGuardSemgrep(), osvStubGuard{}}
		},
		Home:      func() (string, error) { return home, nil },
		ConfigDir: func() (string, error) { return filepath.Join(home, ".config"), nil },
	}
}

// fixture copies testdata/guard/<name> into a temp dir, so nothing reads the repo copy in place.
func fixture(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("..", "..", "testdata", "guard", name)
	dst := filepath.Join(t.TempDir(), filepath.Base(name))
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

type guardJSON struct {
	Checks []struct {
		Tool, Status, Reason string
	} `json:"checks"`
	Findings []struct {
		ID       string `json:"id"`
		RuleID   string `json:"rule_id"`
		Title    string `json:"title"`
		Severity string `json:"severity"`
		Location struct {
			File string `json:"file"`
		} `json:"location"`
	} `json:"findings"`
}

// runGuard runs the command twice (terminal and JSON) and returns both outputs and the exit code.
func runGuard(t *testing.T, deps GuardDeps, args ...string) (term string, js guardJSON, raw string, code int) {
	t.Helper()
	var out, errb bytes.Buffer
	code = Guard(context.Background(), args, deps, &out, &errb)
	term = out.String() + errb.String()
	var jout, jerr bytes.Buffer
	jcode := Guard(context.Background(), append([]string{"--format", "json"}, args...), deps, &jout, &jerr)
	if jcode != code {
		t.Fatalf("exit code terminal %d != json %d", code, jcode)
	}
	raw = jout.String() + jerr.String()
	if code != ExitUsage && jout.Len() > 0 && strings.HasPrefix(strings.TrimSpace(jout.String()), "{") {
		if err := json.Unmarshal(jout.Bytes(), &js); err != nil {
			t.Fatalf("json: %v\n%s", err, jout.String())
		}
	}
	return term, js, raw, code
}

func status(js guardJSON, tool string) string {
	for _, c := range js.Checks {
		if c.Tool == tool {
			return c.Status
		}
	}
	return ""
}

func countRule(js guardJSON, rule, titlePart string) int {
	n := 0
	for _, f := range js.Findings {
		if f.RuleID == rule && strings.Contains(f.Title, titlePart) {
			n++
		}
	}
	return n
}

func highOrCritical(js guardJSON) int {
	n := 0
	for _, f := range js.Findings {
		if f.Severity == "high" || f.Severity == "critical" {
			n++
		}
	}
	return n
}

func TestGuardConfigPlanted(t *testing.T) {
	home := t.TempDir()
	dir := fixture(t, "configs")
	term, js, raw, code := runGuard(t, testGuardDeps(t, home), filepath.Join(dir, ".mcp.json"))
	if code != ExitFindings {
		t.Fatalf("exit %d, want %d\n%s", code, ExitFindings, term)
	}
	for _, want := range []struct{ rule, server string }{
		{"guard/supply-unpinned-launch", `"weather"`},
		{"guard/supply-unpinned-launch", `"time"`},
		{"guard/config-plaintext-secret", `"search"`},
		{"guard/config-broad-fs-root", `"files"`},
	} {
		if countRule(js, want.rule, want.server) != 1 {
			t.Errorf("want one %s for %s\n%s", want.rule, want.server, term)
		}
	}
	for _, pinned := range []string{`"search"`, `"files"`} {
		if countRule(js, "guard/supply-unpinned-launch", pinned) != 0 {
			t.Errorf("pinned %s reported as unpinned", pinned)
		}
	}
	if s := status(js, "guard-tool-shadowing"); s != "not_checked" {
		t.Errorf("tool shadowing = %q, want not_checked (never pass)", s)
	}
	if s := status(js, "guard-package-age"); s != "not_checked" {
		t.Errorf("package age offline = %q, want not_checked", s)
	}
	// node ./servers/notes-a/index.js: the local server folders are checked too.
	for _, f := range []string{"servers/notes-a", "servers/notes-b"} {
		if status(js, "guard-text ("+f+")") != "pass" || status(js, "guard-semgrep ("+f+")") != "not_checked" {
			t.Errorf("folder %s not checked as a server folder: %+v", f, js.Checks)
		}
	}
	if !strings.Contains(term, "dangerous-capability and exfiltration checks did not run") {
		t.Errorf("semgrep banner missing:\n%s", term)
	}
	if strings.Contains(term, fakeSecret) || strings.Contains(raw, fakeSecret) || strings.Contains(raw, "9f3c2a7b") {
		t.Fatal("the secret value appeared in the output")
	}
}

func TestGuardCleanConfig(t *testing.T) {
	dir := fixture(t, "configs")
	term, js, _, code := runGuard(t, testGuardDeps(t, t.TempDir()), filepath.Join(dir, "clean.mcp.json"))
	if code != ExitOK || highOrCritical(js) != 0 {
		t.Fatalf("exit %d, %d high/critical\n%s", code, highOrCritical(js), term)
	}
	if s := status(js, "guard-config ("+filepath.ToSlash(filepath.Join(dir, "clean.mcp.json"))+")"); s != "pass" {
		t.Errorf("config check = %q, want pass; %+v", s, js.Checks)
	}
}

func TestGuardFolders(t *testing.T) {
	cases := []struct {
		fixture  string
		code     int
		statuses map[string]string
		findings bool
	}{
		{"skill-poisoned", ExitFindings, map[string]string{"guard-skills": "fail"}, true},
		{"skill-clean", ExitOK, map[string]string{"guard-skills": "pass"}, false},
		{"shell-exec", ExitOK, map[string]string{"guard-semgrep": "not_checked", "guard-text": "pass"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			term, js, _, code := runGuard(t, testGuardDeps(t, t.TempDir()), fixture(t, tc.fixture))
			if code != tc.code {
				t.Errorf("exit %d, want %d\n%s", code, tc.code, term)
			}
			for tool, want := range tc.statuses {
				if got := status(js, tool); got != want {
					t.Errorf("%s = %q, want %q", tool, got, want)
				}
			}
			if (len(js.Findings) > 0) != tc.findings {
				t.Errorf("findings = %d\n%s", len(js.Findings), term)
			}
			if tc.fixture == "shell-exec" && !strings.Contains(term, "dangerous-capability and exfiltration checks did not run: ") {
				t.Errorf("semgrep banner missing:\n%s", term)
			}
			if !tc.findings && !strings.Contains(term, "No known issues found in ") {
				t.Errorf("clean message missing:\n%s", term)
			}
		})
	}
}

func write(t *testing.T, p, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestGuardDiscovery(t *testing.T) {
	home, proj := t.TempDir(), t.TempDir()
	proj, _ = filepath.EvalSymlinks(proj)
	t.Chdir(proj)
	write(t, filepath.Join(proj, ".mcp.json"), `{"mcpServers": {"local": {"command": "node", "args": ["./srv/index.js"]}}}`)
	write(t, filepath.Join(proj, "srv", "index.js"), "console.log('hi')\n")
	// Indented like Claude Code writes it. (Minified, every server is on line 1 and engine.Dedupe
	// merges same-rule findings of different servers: see kb/modules/core.md Gotchas.)
	claude, _ := json.MarshalIndent(map[string]any{
		"mcpServers": map[string]any{"user-srv": map[string]any{"command": "npx", "args": []string{"-y", "@shipwise-fixture/user-mcp@latest"}}},
		"projects": map[string]any{
			proj:           map[string]any{"mcpServers": map[string]any{"this-proj": map[string]any{"command": "npx", "args": []string{"-y", "@shipwise-fixture/here-mcp@latest"}}}},
			"/other/place": map[string]any{"mcpServers": map[string]any{"other-proj": map[string]any{"command": "npx", "args": []string{"-y", "@shipwise-fixture/there-mcp@latest"}}}},
		},
		"history": []string{"private prompt text sk-private-history"},
	}, "", "  ")
	write(t, filepath.Join(home, ".claude.json"), string(claude))
	// Claude Desktop config exists but is broken, and holds a secret-looking value.
	write(t, filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"), `{"mcpServers": {"x": {"env": {"K": "sk-desktop-secret-123"}}, }`)

	term, js, raw, code := runGuard(t, testGuardDeps(t, home))
	if code != ExitOK {
		t.Errorf("exit %d\n%s", code, term)
	}
	for _, want := range []string{".mcp.json: 1 MCP server(s)", "~/.claude.json: 2 MCP server(s)", "~/.config/Claude/claude_desktop_config.json: could not be read"} {
		if !strings.Contains(term, want) {
			t.Errorf("header misses %q\n%s", want, term)
		}
	}
	if strings.Contains(term, ".cursor/mcp.json") {
		t.Error("a missing config is listed")
	}
	if s := status(js, "guard-config (~/.config/Claude/claude_desktop_config.json)"); s != "not_checked" {
		t.Errorf("malformed config = %q, want not_checked", s)
	}
	if countRule(js, "guard/supply-unpinned-launch", "this-proj") != 1 || countRule(js, "guard/supply-unpinned-launch", "user-srv") != 1 {
		t.Errorf("user and this project's servers must be checked\n%s", term)
	}
	if strings.Contains(raw+term, "other-proj") {
		t.Error("another project's server was checked")
	}
	if status(js, "guard-text (srv)") != "pass" {
		t.Errorf("the local server folder srv was not checked: %+v", js.Checks)
	}
	for _, secret := range []string{"sk-desktop-secret-123", "sk-private-history"} {
		if strings.Contains(raw+term, secret) {
			t.Fatalf("%s leaked into the output", secret)
		}
	}
}

func TestGuardUsage(t *testing.T) {
	deps := testGuardDeps(t, t.TempDir())
	t.Chdir(t.TempDir())
	for _, args := range [][]string{
		{"npm:@scope/pkg"}, {"pypi:requests"}, {"https://github.com/a/b"}, {"git@github.com:a/b.git"},
		{"/does/not/exist"}, {"a", "b"}, {"--format", "xml", "."},
	} {
		var out, errb bytes.Buffer
		if code := Guard(context.Background(), args, deps, &out, &errb); code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUsage)
		}
		if strings.HasPrefix(args[0], "npm:") && !strings.Contains(errb.String(), "not supported yet (planned)") {
			t.Errorf("npm target message: %s", errb.String())
		}
	}
	var out bytes.Buffer
	if code := Guard(context.Background(), nil, deps, &out, &out); code != ExitOK || !strings.Contains(out.String(), "No agent config found") {
		t.Errorf("no configs: exit %d\n%s", code, out.String())
	}
}
