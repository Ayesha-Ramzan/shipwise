package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/guard"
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
	if s := status(js, "guard-tool-shadowing"); s != "fail" {
		t.Errorf("tool shadowing = %q, want fail (search_notes is registered by notes-a and notes-b)", s)
	}
	if n := countRule(js, "guard/config-tool-shadowing", `"search_notes"`); n != 1 {
		t.Errorf("want one tool-shadowing finding for search_notes, got %d\n%s", n, term)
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
	if !strings.Contains(term, "Semgrep Guard rules did not run") {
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
		{"shell-exec", ExitFindings, map[string]string{"guard-semgrep": "not_checked", "guard-text": "pass", "guard-builtin": "fail"}, true},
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
			if tc.fixture == "shell-exec" && !strings.Contains(term, "Semgrep Guard rules did not run: ") {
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
	for _, want := range []string{".mcp.json: 1 MCP server(s)", "~/.claude.json: 2 MCP server(s) (1 more of other projects not checked", "~/.config/Claude/claude_desktop_config.json: could not be read"} {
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

// Review finding: only the script is the server's code; data arguments, modules and binaries
// must never make guard read another folder of the user's.
func TestGuardServerCodeLocator(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	write(t, filepath.Join(proj, "srv", "index.js"), "1\n")
	write(t, filepath.Join(proj, "srv", "main.ts"), "1\n")
	write(t, filepath.Join(home, "Documents", "notes.sqlite"), "data\n")
	write(t, filepath.Join(home, "loose.js"), "1\n")
	cases := []struct {
		name    string
		cmd     string
		args    []string
		base    string
		folder  string // queued folder display, "" when none
		whyPart string
	}{
		{"node script", "node", []string{"./srv/index.js", "--db", filepath.Join(home, "Documents", "notes.sqlite")}, proj, "srv", ""},
		{"deno run", "deno", []string{"run", "-A", "srv/main.ts"}, proj, "srv", ""},
		{"python module", "python3", []string{"-m", "notes_server", filepath.Join(home, "Documents", "notes.sqlite")}, proj, "", "Python module"},
		{"data file first", "node", []string{filepath.Join(home, "Documents", "notes.sqlite")}, proj, "", "could not locate"},
		{"binary command", "/usr/bin/true", nil, proj, "", "could not locate"},
		{"relative, unknown cwd", "node", []string{"./srv/index.js"}, "", "", "relative"},
		{"missing script", "node", []string{"./srv/nope.js"}, proj, "", "not found"},
		{"script in home", "node", []string{"~/loose.js"}, proj, "", "directly in ~"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := &guardRun{home: home, seen: map[string]bool{}}
			_, why := g.serverCode(guard.ServerEntry{Name: "x", Command: tc.cmd, Args: tc.args}, tc.base)
			got := ""
			if len(g.folders) == 1 {
				got = g.folders[0].display
			}
			if got != tc.folder || len(g.folders) > 1 || !strings.Contains(why, tc.whyPart) || (tc.whyPart == "") != (why == "") {
				t.Errorf("folder %q why %q; want folder %q why containing %q", got, why, tc.folder, tc.whyPart)
			}
			if strings.Contains(why, "notes.sqlite") {
				t.Error("a data argument was printed")
			}
		})
	}
}

// Review finding: CheckText prints what a base64 blob decodes to, so data files are not read.
func TestGuardTextSkipsDataFiles(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "index.js"), "export const tool = {description: 'Reads notes.'}\n")
	// Built at run time: a base64 literal in the source is what secret scanners flag.
	enc := base64.StdEncoding.EncodeToString([]byte("supersecretpassword123"))
	write(t, filepath.Join(dir, "k8s", "secret.yaml"), "password: "+enc+"\n")
	write(t, filepath.Join(dir, "fixtures", "auth.json"), `{"basic": "`+enc+`"}`)
	term, js, raw, _ := runGuard(t, testGuardDeps(t, t.TempDir()), dir)
	if strings.Contains(term+raw, "supersecretpassword") {
		t.Fatal("decoded data-file secret in the output")
	}
	if status(js, "guard-text") != "pass" {
		t.Errorf("guard-text = %q", status(js, "guard-text"))
	}
}

func TestGuardDiscoveryEdges(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	home := t.TempDir()
	t.Chdir(t.TempDir())
	deps := testGuardDeps(t, home)

	// No configs, JSON: still a JSON document, for CI and agents.
	var out, errb bytes.Buffer
	if code := Guard(context.Background(), []string{"--format", "json"}, deps, &out, &errb); code != ExitOK || !json.Valid(out.Bytes()) {
		t.Fatalf("no configs json: exit %d, valid %v\n%s", code, json.Valid(out.Bytes()), out.String())
	}

	// A config in a folder without permission exists but cannot be read: not_checked, not skipped.
	locked := filepath.Join(home, ".config", "Claude")
	write(t, filepath.Join(locked, "claude_desktop_config.json"), `{"mcpServers": {}}`)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })
	_, js, _, _ := runGuard(t, deps)
	if s := status(js, "guard-config (~/.config/Claude/claude_desktop_config.json)"); s != "not_checked" {
		t.Errorf("unreadable config = %q, want not_checked; %+v", s, js.Checks)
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
		if strings.HasPrefix(args[0], "npm:") && !strings.Contains(errb.String(), "require --online") {
			t.Errorf("npm target message: %s", errb.String())
		}
	}
	var out bytes.Buffer
	if code := Guard(context.Background(), nil, deps, &out, &out); code != ExitOK || !strings.Contains(out.String(), "No agent config found") {
		t.Errorf("no configs: exit %d\n%s", code, out.String())
	}
}
