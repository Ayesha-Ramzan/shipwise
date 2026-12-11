package initcmd

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/skillpack"
)

type env struct {
	project, home, codexHome string
	onPath                   map[string]bool
}

func newEnv(t *testing.T, onPath ...string) *env {
	e := &env{project: t.TempDir(), home: t.TempDir(), onPath: map[string]bool{"shipwise": true}}
	for _, b := range onPath {
		e.onPath[b] = true
	}
	return e
}

func (e *env) run(t *testing.T, input string, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	args = append([]string{"--dir", e.project}, args...) // a later --dir in args wins
	code := Run(args, Options{
		Home: e.home, CodexHome: e.codexHome, In: strings.NewReader(input), Out: &out, Err: &errb,
		LookPath: func(name string) (string, error) {
			if e.onPath[name] {
				return "/usr/bin/" + name, nil
			}
			return "", errors.New("not found")
		},
	})
	return code, out.String() + errb.String()
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// snapshot maps every file under the dirs to its content, to prove that nothing was written.
func snapshot(t *testing.T, dirs ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, d := range dirs {
		filepath.WalkDir(d, func(p string, de fs.DirEntry, err error) error {
			if err == nil && !de.IsDir() {
				b, _ := os.ReadFile(p)
				out[p] = string(b)
			}
			return nil
		})
	}
	return out
}

func keys(m map[string]string) []string {
	var k []string
	for p := range m {
		k = append(k, p)
	}
	sort.Strings(k)
	return k
}

func TestEachAgentFreshAndIdempotent(t *testing.T) {
	skill := filepath.Join("shipwise-audit", "SKILL.md")
	cases := map[string][]string{ // agent → files it must create (P: project, H: home)
		"claude":   {"P.mcp.json", "P" + filepath.Join(".claude", "skills", skill), "PCLAUDE.md"},
		"cursor":   {"P" + filepath.Join(".cursor", "mcp.json"), "P" + filepath.Join(".cursor", "rules", "shipwise.mdc")},
		"codex":    {"H" + filepath.Join(".codex", "config.toml"), "P" + filepath.Join(".agents", "skills", skill), "PAGENTS.md"},
		"windsurf": {"H" + filepath.Join(".codeium", "windsurf", "mcp_config.json"), "P" + filepath.Join(".agents", "skills", skill), "P" + filepath.Join(".windsurf", "rules", "shipwise.md")},
		"gemini":   {"P" + filepath.Join(".gemini", "settings.json"), "PGEMINI.md"},
	}
	for name, files := range cases {
		e := newEnv(t)
		code, out := e.run(t, "", "--agent", name, "--yes")
		if code != 0 {
			t.Fatalf("%s: code %d\n%s", name, code, out)
		}
		for _, f := range files {
			base := e.project
			if f[0] == 'H' {
				base = e.home
			}
			body := read(t, filepath.Join(base, f[1:]))
			if !strings.Contains(body, "shipwise") {
				t.Errorf("%s: %s lacks shipwise:\n%s", name, f, body)
			}
		}
		before := snapshot(t, e.project, e.home)
		code, out = e.run(t, "", "--agent", name, "--yes")
		if code != 0 || !strings.Contains(out, "Nothing to change.") {
			t.Errorf("%s: second run not a no-op (code %d):\n%s", name, code, out)
		}
		if after := snapshot(t, e.project, e.home); len(after) != len(before) {
			t.Errorf("%s: second run wrote files: %v", name, keys(after))
		}
	}
}

func TestRuleFileHeaders(t *testing.T) {
	e := newEnv(t)
	if code, out := e.run(t, "", "--agent", "cursor,windsurf", "--yes"); code != 0 {
		t.Fatal(out)
	}
	if mdc := read(t, filepath.Join(e.project, ".cursor", "rules", "shipwise.mdc")); !strings.HasPrefix(mdc, "---\ndescription:") || !strings.Contains(mdc, "alwaysApply: true") {
		t.Errorf("cursor rule:\n%s", mdc)
	}
	if ws := read(t, filepath.Join(e.project, ".windsurf", "rules", "shipwise.md")); !strings.HasPrefix(ws, "---\ntrigger: always_on\n---") {
		t.Errorf("windsurf rule:\n%s", ws)
	}
}

func TestExistingFilesMergedWithBackup(t *testing.T) {
	e := newEnv(t)
	mcp := "{\n  \"mcpServers\": {\n    \"db\": {\"command\": \"db-mcp\"}\n  }\n}\n"
	claude := "# My project\n\nUse tabs.\n"
	write(t, filepath.Join(e.project, ".mcp.json"), mcp)
	write(t, filepath.Join(e.project, "CLAUDE.md"), claude)
	write(t, filepath.Join(e.project, "CLAUDE.md.shipwise.bak"), "an older backup\n")

	code, out := e.run(t, "", "--agent", "claude", "--yes")
	if code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	gotMCP := read(t, filepath.Join(e.project, ".mcp.json"))
	if !strings.Contains(gotMCP, `"db": {"command": "db-mcp"}`) || !strings.Contains(gotMCP, `"shipwise"`) {
		t.Errorf(".mcp.json:\n%s", gotMCP)
	}
	if got := read(t, filepath.Join(e.project, ".mcp.json.shipwise.bak")); got != mcp {
		t.Errorf("backup of .mcp.json = %q", got)
	}
	gotClaude := read(t, filepath.Join(e.project, "CLAUDE.md"))
	if !strings.HasPrefix(gotClaude, claude) || !strings.Contains(gotClaude, markerStart) {
		t.Errorf("CLAUDE.md:\n%s", gotClaude)
	}
	// The existing backup is never overwritten; the new one gets the next free name.
	if got := read(t, filepath.Join(e.project, "CLAUDE.md.shipwise.bak")); got != "an older backup\n" {
		t.Errorf("older backup overwritten: %q", got)
	}
	if got := read(t, filepath.Join(e.project, "CLAUDE.md.shipwise.bak.1")); got != claude {
		t.Errorf("new backup = %q", got)
	}
	if !strings.Contains(out, "backup: CLAUDE.md.shipwise.bak.1") {
		t.Errorf("output does not name the backup:\n%s", out)
	}
	// New files get no backup.
	if _, err := os.Stat(filepath.Join(e.project, ".claude", "skills", "shipwise-fix", "SKILL.md.shipwise.bak")); err == nil {
		t.Error("backup written for a new file")
	}
}

func TestMalformedConfigRefusedOthersApplied(t *testing.T) {
	e := newEnv(t)
	bad := "{ \"mcpServers\": { // my servers\n} }\n"
	path := filepath.Join(e.project, ".cursor", "mcp.json")
	write(t, path, bad)

	code, out := e.run(t, "", "--agent", "cursor", "--yes")
	if code != 1 || !strings.Contains(out, "REFUSED") || !strings.Contains(out, "by hand") {
		t.Fatalf("code %d\n%s", code, out)
	}
	if got := read(t, path); got != bad {
		t.Errorf("malformed config changed: %q", got)
	}
	if _, err := os.Stat(path + ".shipwise.bak"); err == nil {
		t.Error("backup written for a refused file")
	}
	if !strings.Contains(read(t, filepath.Join(e.project, ".cursor", "rules", "shipwise.mdc")), markerStart) {
		t.Error("the rules file was not written although only mcp.json was refused")
	}
}

func TestMalformedConfigPerAgent(t *testing.T) {
	cases := []struct {
		agent, file, body string
		home              bool
	}{
		{"claude", ".mcp.json", `{"mcpServers": [}`, false},
		{"codex", filepath.Join(".codex", "config.toml"), "mcp_servers = { db = {} }\n", true},
		{"windsurf", filepath.Join(".codeium", "windsurf", "mcp_config.json"), "{,}", true},
		{"gemini", filepath.Join(".gemini", "settings.json"), "{\n  // theme\n  \"theme\": \"dark\"\n}\n", false},
	}
	for _, c := range cases {
		e := newEnv(t)
		base := e.project
		if c.home {
			base = e.home
		}
		path := filepath.Join(base, c.file)
		write(t, path, c.body)
		code, out := e.run(t, "", "--agent", c.agent, "--yes")
		if code != 1 || !strings.Contains(out, "REFUSED") {
			t.Errorf("%s: code %d\n%s", c.agent, code, out)
		}
		if read(t, path) != c.body {
			t.Errorf("%s: malformed config changed", c.agent)
		}
		if _, err := os.Stat(path + ".shipwise.bak"); err == nil {
			t.Errorf("%s: backup written for a refused file", c.agent)
		}
	}
}

func TestCodexHome(t *testing.T) {
	e := newEnv(t)
	e.codexHome = t.TempDir()
	code, out := e.run(t, "", "--yes")
	if code != 0 || !strings.Contains(out, "Found codex ($CODEX_HOME)") {
		t.Fatalf("code %d\n%s", code, out)
	}
	if !strings.Contains(read(t, filepath.Join(e.codexHome, "config.toml")), "[mcp_servers.shipwise]") {
		t.Error("config.toml not written to $CODEX_HOME")
	}
	if _, err := os.Stat(filepath.Join(e.home, ".codex")); err == nil {
		t.Error("wrote ~/.codex although CODEX_HOME is set")
	}
}

func TestBrokenMarkersRefused(t *testing.T) {
	e := newEnv(t)
	agents := "mine\n" + markerStart + "\nhalf a block\n"
	write(t, filepath.Join(e.project, "AGENTS.md"), agents)
	code, out := e.run(t, "", "--agent", "codex", "--yes")
	if code != 1 || !strings.Contains(out, "unbalanced") {
		t.Fatalf("code %d\n%s", code, out)
	}
	if read(t, filepath.Join(e.project, "AGENTS.md")) != agents {
		t.Error("AGENTS.md changed")
	}
}

func TestExistingShipwiseEntryKept(t *testing.T) {
	e := newEnv(t)
	toml := "[mcp_servers.shipwise]\ncommand = \"/opt/shipwise\"\nargs = [\"mcp\"]\n"
	write(t, filepath.Join(e.home, ".codex", "config.toml"), toml)
	code, out := e.run(t, "", "--agent", "codex", "--yes")
	if code != 0 || !strings.Contains(out, "keep") {
		t.Fatalf("code %d\n%s", code, out)
	}
	if read(t, filepath.Join(e.home, ".codex", "config.toml")) != toml {
		t.Error("existing shipwise entry changed")
	}
}

func TestDryRunAndDeclineWriteNothing(t *testing.T) {
	for _, c := range []struct {
		name, input string
		args        []string
	}{
		{"dry-run", "y\n", []string{"--dry-run"}},
		{"answer no", "n\n", nil},
		{"empty answer", "\n", nil},
		{"no input", "", nil},
	} {
		e := newEnv(t)
		write(t, filepath.Join(e.project, "CLAUDE.md"), "mine\n")
		before := snapshot(t, e.project, e.home)
		code, out := e.run(t, c.input, append([]string{"--agent", "claude,codex"}, c.args...)...)
		if code != 0 {
			t.Errorf("%s: code %d\n%s", c.name, code, out)
		}
		if after := snapshot(t, e.project, e.home); len(after) != len(before) || after[filepath.Join(e.project, "CLAUDE.md")] != "mine\n" {
			t.Errorf("%s: files written: %v", c.name, keys(after))
		}
		// The full diff is shown before anything is decided.
		for _, s := range []string{"+++ .mcp.json (new file)", "--- CLAUDE.md", "+" + markerStart, filepath.Join("~", ".codex", "config.toml")} {
			if !strings.Contains(out, s) {
				t.Errorf("%s: output lacks %q:\n%s", c.name, s, out)
			}
		}
	}
}

func TestConfirmYesWrites(t *testing.T) {
	e := newEnv(t)
	code, out := e.run(t, "yes\n", "--agent", "gemini")
	if code != 0 || !strings.Contains(out, "Apply these") || !strings.Contains(out, "wrote") {
		t.Fatalf("code %d\n%s", code, out)
	}
	if !strings.Contains(read(t, filepath.Join(e.project, "GEMINI.md")), markerStart) {
		t.Error("GEMINI.md not written")
	}
}

func TestSymlinkedRulesFileEditedAtTarget(t *testing.T) {
	e := newEnv(t)
	write(t, filepath.Join(e.project, "AGENTS.md"), "shared rules\n")
	if err := os.Symlink("AGENTS.md", filepath.Join(e.project, "CLAUDE.md")); err != nil {
		t.Fatal(err)
	}
	if code, out := e.run(t, "", "--agent", "claude,codex", "--yes"); code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	if info, err := os.Lstat(filepath.Join(e.project, "CLAUDE.md")); err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Fatal("CLAUDE.md is no longer a symlink")
	}
	if got := read(t, filepath.Join(e.project, "AGENTS.md")); strings.Count(got, markerStart) != 1 || !strings.HasPrefix(got, "shared rules\n") {
		t.Errorf("AGENTS.md:\n%s", got)
	}
}

func TestSharedSkillsDirPlannedOnce(t *testing.T) {
	e := newEnv(t)
	code, out := e.run(t, "", "--agent", "codex,windsurf", "--dry-run")
	if code != 0 {
		t.Fatal(out)
	}
	if n := strings.Count(out, "+++ "+filepath.Join(".agents", "skills", "shipwise-audit", "SKILL.md")); n != 1 {
		t.Errorf("shared skill planned %d times", n)
	}
}

func TestChangedSkillReplacedWithBackup(t *testing.T) {
	e := newEnv(t)
	path := filepath.Join(e.project, ".claude", "skills", "shipwise-fix", "SKILL.md")
	write(t, path, "my edited copy\n")
	if code, out := e.run(t, "", "--agent", "claude", "--yes"); code != 0 || !strings.Contains(out, "-my edited copy") {
		t.Fatalf("code %d\n%s", code, out)
	}
	if read(t, path+".shipwise.bak") != "my edited copy\n" {
		t.Error("edited skill not backed up")
	}
	for _, s := range skillpack.Skills() {
		if s.Name == "shipwise-fix" && read(t, path) != string(s.Content) {
			t.Error("skill not updated")
		}
	}
}

func TestDetection(t *testing.T) {
	e := newEnv(t, "codex")
	if err := os.MkdirAll(filepath.Join(e.project, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, out := e.run(t, "", "--dry-run")
	if code != 0 || !strings.Contains(out, "Found codex (/usr/bin/codex)") || !strings.Contains(out, "Found cursor (./.cursor)") ||
		strings.Contains(out, "Found claude") || strings.Contains(out, "# gemini") {
		t.Fatalf("code %d\n%s", code, out)
	}

	e = newEnv(t)
	if code, out := e.run(t, "", "--dry-run"); code != 1 || !strings.Contains(out, "No supported coding agent found") {
		t.Fatalf("nothing installed: code %d\n%s", code, out)
	}
}

func TestShipwiseNotOnPathWarns(t *testing.T) {
	e := newEnv(t)
	delete(e.onPath, "shipwise")
	if _, out := e.run(t, "", "--agent", "claude", "--dry-run"); !strings.Contains(out, "shipwise is not on PATH") {
		t.Errorf("no PATH warning:\n%s", out)
	}
}

func TestUsage(t *testing.T) {
	e := newEnv(t)
	for _, args := range [][]string{
		{"--agent", "vim"},
		{"--agent", "claude,vim"},
		{"extra"},
		{"--nope"},
		{"--dir", filepath.Join(e.project, "missing")},
	} {
		if code, out := e.run(t, "", args...); code != 2 {
			t.Errorf("%v: code %d\n%s", args, code, out)
		}
	}
}

func TestApplyRefusesStalePlan(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	write(t, path, "now\n")
	if _, err := apply(Change{Path: path, Old: []byte("then\n"), Exists: true, New: []byte("x")}); err == nil {
		t.Error("stale plan applied")
	}
	if _, err := apply(Change{Path: path, New: []byte("x")}); err == nil {
		t.Error("planned as new, but the file appeared meanwhile: applied anyway")
	}
	if read(t, path) != "now\n" {
		t.Error("file changed")
	}
	if _, err := os.Stat(path + ".shipwise.bak"); err == nil {
		t.Error("backup written for a refused apply")
	}
}

func TestApplyKeepsMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := apply(Change{Path: path, Old: []byte("a\n"), Exists: true, Mode: 0o600, New: []byte("b\n")}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + ".shipwise.bak"} {
		if info, _ := os.Stat(p); info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, want 0600 (config files can hold tokens)", p, info.Mode().Perm())
		}
	}
}

// The Guard rule and skill reach every agent that init supports, and a second run adds nothing.
func TestGuardRuleAndSkillInstalledEverywhere(t *testing.T) {
	e := newEnv(t)
	if code, out := e.run(t, "", "--agent", "all", "--yes"); code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	rules := []string{
		filepath.Join(e.project, "CLAUDE.md"),
		filepath.Join(e.project, "AGENTS.md"),
		filepath.Join(e.project, "GEMINI.md"),
		filepath.Join(e.project, ".cursor", "rules", "shipwise.mdc"),
		filepath.Join(e.project, ".windsurf", "rules", "shipwise.md"),
	}
	for _, p := range rules {
		body := read(t, p)
		if strings.Count(body, "Before adding any MCP server, skill or plugin, run Shipwise Guard") != 1 || strings.Count(body, markerStart) != 1 {
			t.Errorf("%s: Guard rule missing or duplicated:\n%s", p, body)
		}
	}
	for _, dir := range []string{filepath.Join(".claude", "skills"), filepath.Join(".agents", "skills")} {
		skill := read(t, filepath.Join(e.project, dir, "shipwise-guard", "SKILL.md"))
		if !strings.HasPrefix(skill, "---\nname: shipwise-guard\n") {
			t.Errorf("%s: guard skill:\n%s", dir, skill)
		}
	}
	before := snapshot(t, e.project, e.home)
	if code, out := e.run(t, "", "--agent", "all", "--yes"); code != 0 || !strings.Contains(out, "Nothing to change.") {
		t.Fatalf("second run: code %d\n%s", code, out)
	}
	if after := snapshot(t, e.project, e.home); len(after) != len(before) {
		t.Errorf("second run wrote files: %v", keys(after))
	}
}

// A user who ran an older init has the old block: a re-run adds the Guard rule inside the markers,
// keeps their own text, and backs the file up first.
func TestOldRulesBlockUpgradedInPlace(t *testing.T) {
	e := newEnv(t)
	old := "# Mine\n\nuse tabs\n\n" + markerStart + "\n## Shipwise\n\nan older rules block\n" + markerEnd + "\n\n# Also mine\n"
	write(t, filepath.Join(e.project, "CLAUDE.md"), old)
	if code, out := e.run(t, "", "--agent", "claude", "--yes"); code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	got := read(t, filepath.Join(e.project, "CLAUDE.md"))
	if !strings.HasPrefix(got, "# Mine\n\nuse tabs\n\n"+markerStart) || !strings.HasSuffix(got, markerEnd+"\n\n# Also mine\n") ||
		strings.Contains(got, "an older rules block") || strings.Count(got, "run Shipwise Guard") != 1 {
		t.Errorf("CLAUDE.md:\n%s", got)
	}
	if read(t, filepath.Join(e.project, "CLAUDE.md.shipwise.bak")) != old {
		t.Error("the old file was not backed up")
	}
}
