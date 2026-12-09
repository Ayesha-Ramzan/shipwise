package guard

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func server(cmd string, args ...string) ServerEntry {
	return ServerEntry{Name: "s", Command: cmd, Args: args, Source: engine.Location{File: ".mcp.json", Line: 3}}
}

func TestParseLaunch(t *testing.T) {
	cases := []struct {
		s                ServerEntry
		eco, name, ver   string
		pinned, launched bool
	}{
		{server("npx", "-y", "@scope/pkg@latest"), "npm", "@scope/pkg", "latest", false, true},
		{server("npx", "-y", "@scope/pkg@1.2.3"), "npm", "@scope/pkg", "1.2.3", true, true},
		{server("npx", "-y", "pkg"), "npm", "pkg", "", false, true},
		{server("npx", "pkg@^1.2.0"), "npm", "pkg", "^1.2.0", false, true},
		{server("npx", "--yes", "--package", "pkg@2.0.0-rc.1", "--", "pkg-bin"), "npm", "pkg", "2.0.0-rc.1", true, true},
		{server("npx", "--package=pkg@3.0.0", "bin"), "npm", "pkg", "3.0.0", true, true},
		{server("/usr/local/bin/npx.cmd", "-y", "pkg@1.0.0"), "npm", "pkg", "1.0.0", true, true},
		{server("pnpm", "dlx", "pkg@1.0.0"), "npm", "pkg", "1.0.0", true, true},
		{server("npm", "exec", "--", "pkg"), "npm", "pkg", "", false, true},
		{server("bunx", "github:user/repo"), "npm", "github:user/repo", "", false, true},
		{server("npx", "github:user/repo#0123456789abcdef0123456789abcdef01234567"), "npm", "github:user/repo#0123456789abcdef0123456789abcdef01234567", "", true, true},
		{server("npx", "./local-server"), "", "", "", false, false},
		{server("uvx", "mcp-server-time"), "PyPI", "mcp-server-time", "", false, true},
		{server("uvx", "mcp-server-time==0.6.0"), "PyPI", "mcp-server-time", "0.6.0", true, true},
		{server("uvx", "mcp-server-time@0.6.0"), "PyPI", "mcp-server-time", "0.6.0", true, true},
		{server("uvx", "mcp-server-time>=0.6"), "PyPI", "mcp-server-time", ">=0.6", false, true},
		{server("uvx", "--python", "3.12", "--from", "pkg[cli]==1.0.0", "pkg-cli"), "PyPI", "pkg", "1.0.0", true, true},
		{server("uv", "tool", "run", "pkg"), "PyPI", "pkg", "", false, true},
		{server("pipx", "run", "pkg==2.1"), "PyPI", "pkg", "2.1", true, true},
		{server("docker", "run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/org/server"), "docker", "ghcr.io/org/server", "", false, true},
		{server("docker", "run", "-i", "mcp/server:latest"), "docker", "mcp/server", "latest", false, true},
		{server("docker", "run", "mcp/server:1.4"), "docker", "mcp/server", "1.4", true, true},
		{server("docker", "run", "localhost:5000/server"), "docker", "localhost:5000/server", "", false, true},
		{server("docker", "run", "mcp/server@sha256:abc"), "docker", "mcp/server", "sha256:abc", true, true},
		{server("node", "./server.js"), "", "", "", false, false},
		{ServerEntry{URL: "https://x.test/mcp"}, "", "", "", false, false},
	}
	for _, tc := range cases {
		l, ok := ParseLaunch(tc.s)
		if ok != tc.launched || l.Ecosystem != tc.eco || l.Name != tc.name || l.Version != tc.ver || l.Pinned != tc.pinned {
			t.Errorf("%s %v → %+v ok=%v", tc.s.Command, tc.s.Args, l, ok)
		}
	}
}

func TestTyposquat(t *testing.T) {
	cases := []struct {
		spec  string
		cmd   string
		want  engine.Severity
		found bool
	}{
		{"@modelcontextprotocol/server-filesystem@1.0.0", "npx", 0, false},                   // the real one
		{"@modelcontextprotocoI/server-filesystem@1.0.0", "npx", engine.SeverityHigh, true},  // capital I for l
		{"@modelcontextprotocol/server-filesytem@1.0.0", "npx", engine.SeverityMedium, true}, // one letter dropped
		{"@modelcontextprotocol/server_github@1.0.0", "npx", engine.SeverityHigh, true},      // separator swap
		{"@modelcontextprotocol/server-gitlab@1.0.0", "npx", 0, false},                       // a different real server
		{"@playwrigth/mcp@1.0.0", "npx", engine.SeverityMedium, true},                        // adjacent swap
		{"@shipwise-fixture/weather-mcp@1.0.0", "npx", 0, false},
		{"mcp-server-fecth==1.0", "uvx", engine.SeverityMedium, true},
		{"mcp_server_fetch==1.0", "uvx", 0, false}, // PEP 503: the same package
		{"mcq==1.0", "uvx", 0, false},              // short names get no distance check
	}
	for _, tc := range cases {
		s := server(tc.cmd, "-y", tc.spec)
		if tc.cmd == "uvx" {
			s = server(tc.cmd, tc.spec)
		}
		var got []engine.Finding
		for _, f := range CheckServerConfig(s) {
			if f.RuleID == RuleTyposquat {
				got = append(got, f)
			}
		}
		if (len(got) == 1) != tc.found || (tc.found && got[0].Severity != tc.want) {
			t.Errorf("%s: %+v", tc.spec, got)
		}
	}
}

func TestOSADistance(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		d    int
	}{{"abc", "abc", 0}, {"abc", "acb", 1}, {"abc", "ab", 1}, {"kitten", "sitting", 3}, {"", "ab", 2}} {
		if got := osaDistance(tc.a, tc.b); got != tc.d {
			t.Errorf("osa(%q,%q) = %d", tc.a, tc.b, got)
		}
	}
}

func TestSecrets(t *testing.T) {
	// Built at runtime, like the token shapes below: a secret-shaped literal in the source would
	// trip the repository's own secret scan (make self-scan).
	fake := "abcd1234" + "efgh5678"
	catch := []ServerEntry{
		{Env: map[string]string{"SEARCH_API_KEY": "FAKE_KEY_shipwise_fixture_9f3c2a7b41d84e06c5"}},
		{Env: map[string]string{"X": "ghp_" + strings.Repeat("a1B2", 9)}},                         // shape, any key name
		{Headers: map[string]string{"Authorization": "Bearer sk-ant-" + strings.Repeat("x", 30)}}, // bearer stripped
		{URL: "https://mcp.example.test/sse?api_key=" + fake},
		{Args: []string{"postgresql://app:s3cr3tPassw0rd@localhost/db"}},
		{Args: []string{"--api-key", fake}},
		{Args: []string{"--token=" + fake}},
		{Args: []string{"AKIA" + strings.Repeat("A", 16)}},
	}
	for _, s := range catch {
		s.Name, s.Source = "s", engine.Location{File: "c.json", Line: 1}
		fs := secretFindings(s)
		if len(fs) != 1 || fs[0].Severity != engine.SeverityHigh {
			t.Errorf("not caught: %+v → %+v", s, fs)
			continue
		}
		// The finding must never carry the whole secret.
		for _, v := range append(append(append(mapValues(s.Env), mapValues(s.Headers)...), s.Args...), s.URL) {
			if len(v) > 12 && strings.Contains(fs[0].Title+fs[0].Risk+fs[0].Solution, strings.TrimPrefix(v, "Bearer ")) {
				t.Errorf("secret leaked in finding: %q", fs[0].Title)
			}
		}
	}
	clean := []ServerEntry{
		{Env: map[string]string{"WEATHER_API_KEY": "${WEATHER_API_KEY}", "TOKEN": "$GITHUB_TOKEN", "PASSWORD": "%DB_PASSWORD%"}},
		{Env: map[string]string{"API_KEY": "your-api-key-here", "SECRET": "<secret>", "AUTH_MODE": "oauth", "PORT": "8080", "LOG_LEVEL": "debug"}},
		{Env: map[string]string{"SESSION_DIR": "/var/lib/app/sessions", "TOKEN_URL": "https://auth.example.test/token"}},
		{Headers: map[string]string{"Authorization": "Bearer ${DOCS_TOKEN}", "Accept": "application/json"}},
		{URL: "https://mcp.example.test/sse"},
		{Args: []string{"-y", "@scope/auth-server@1.0.0", "--token-file", "./token.txt", "postgresql://localhost/db"}},
	}
	for _, s := range clean {
		s.Name = "s"
		if fs := secretFindings(s); len(fs) != 0 {
			t.Errorf("false positive: %+v → %v", s, fs[0].Title)
		}
	}
}

func mapValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestMask(t *testing.T) {
	if got := mask("short-secret"); got != "**** (12 characters)" {
		t.Errorf("mask = %q", got)
	}
	if got := mask("FAKE_KEY_shipwise_fixture"); got != "FAKE… (25 characters)" {
		t.Errorf("mask = %q", got)
	}
}

func TestBroadRoots(t *testing.T) {
	for _, a := range []string{"/", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%", "C:\\", "C:/", "/home", "/Users/", "/home/alice", "/Users/bob/", "--root=/"} {
		fs := broadRootFindings(server("npx", "-y", "@scope/fs@1.0.0", a))
		if len(fs) != 1 || fs[0].Severity != engine.SeverityHigh || fs[0].Location.Line != 3 {
			t.Errorf("%q not caught: %+v", a, fs)
		}
	}
	for _, a := range []string{"./docs", "/home/alice/projects/app", "/tmp/data", "~/notes", "/srv/data/"} {
		if fs := broadRootFindings(server("npx", "-y", "@scope/fs@1.0.0", a)); len(fs) != 0 {
			t.Errorf("false positive on %q", a)
		}
	}
	// The launch spec itself is never a root: `npx /` is not a filesystem grant.
	if fs := broadRootFindings(server("docker", "run", "-v", "/:/host", "img:1")); len(fs) != 0 {
		t.Errorf("docker volume flagged as arg root: %+v", fs)
	}
}

func TestCheckToolShadowing(t *testing.T) {
	servers := []ServerEntry{
		{Name: "notes-a", Source: engine.Location{File: ".mcp.json", Line: 21}},
		{Name: "notes-b", Source: engine.Location{File: ".mcp.json", Line: 25}},
		{Name: "weather", Source: engine.Location{File: ".mcp.json", Line: 3}},
	}
	tools := map[string][]string{
		"notes-a": {"search_notes", "add_note"},
		"notes-b": {"search_notes", "search_notes"},
		"weather": {"forecast"},
	}
	fs := CheckToolShadowing(servers, tools)
	if len(fs) != 1 || fs[0].Severity != engine.SeverityMedium || fs[0].Location.Line != 21 ||
		!strings.Contains(fs[0].Title, `"notes-a"`) || !strings.Contains(fs[0].Title, `"notes-b"`) || !strings.Contains(fs[0].Title, "search_notes") {
		t.Fatalf("findings = %+v", fs)
	}
	if fs := CheckToolShadowing(servers, nil); len(fs) != 0 {
		t.Fatalf("no tool lists: %+v", fs)
	}
}

// qa's configs fixture: every planted issue at its line, and the clean config without any high
// or critical finding.
func TestConfigFixtures(t *testing.T) {
	type got struct {
		rule string
		line int
		sev  engine.Severity
	}
	run := func(file string) []got {
		servers, err := ParseConfig(filepath.Join(fixtureRoot, "configs", file), file)
		if err != nil {
			t.Fatal(err)
		}
		var out []got
		for _, s := range servers {
			for _, f := range CheckServerConfig(s) {
				out = append(out, got{f.RuleID, f.Location.Line, f.Severity})
			}
		}
		tools := map[string][]string{"notes-a": {"search_notes"}, "notes-b": {"search_notes"}, "notes": {"search_notes"}}
		for _, f := range CheckToolShadowing(servers, tools) {
			out = append(out, got{f.RuleID, f.Location.Line, f.Severity})
		}
		return out
	}
	planted := run(".mcp.json")
	want := []got{
		{RuleBroadFSRoot, 20, engine.SeverityHigh},         // files: "/"
		{RulePlaintextSecret, 15, engine.SeverityHigh},     // search: env.SEARCH_API_KEY
		{RuleUnpinnedLaunch, 9, engine.SeverityMedium},     // time: uvx without a version
		{RuleUnpinnedLaunch, 5, engine.SeverityMedium},     // weather: @latest
		{RuleConfigToolShadows, 22, engine.SeverityMedium}, // notes-a and notes-b
	}
	if !slices.Equal(planted, want) {
		t.Fatalf("planted = %+v\nwant %+v", planted, want)
	}
	for _, g := range run("clean.mcp.json") {
		if g.sev >= engine.SeverityHigh {
			t.Errorf("clean.mcp.json: %+v", g)
		}
	}
}
