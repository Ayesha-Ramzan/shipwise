package guard

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseConfigFixture(t *testing.T) {
	servers, err := ParseConfig(filepath.Join(fixtureRoot, "configs", ".mcp.json"), ".mcp.json")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]ServerEntry{}
	var names []string
	for _, s := range servers {
		byName[s.Name] = s
		names = append(names, s.Name)
	}
	if !reflect.DeepEqual(names, []string{"files", "notes-a", "notes-b", "search", "time", "weather"}) {
		t.Fatalf("servers = %v", names)
	}
	w := byName["weather"]
	if w.Command != "npx" || !reflect.DeepEqual(w.Args, []string{"-y", "@shipwise-fixture/weather-mcp@latest"}) || w.Source.Line != 3 || w.Source.File != ".mcp.json" {
		t.Fatalf("weather = %+v", w)
	}
	s := byName["search"]
	if s.Env["SEARCH_API_KEY"] == "" || s.Line("env.SEARCH_API_KEY") != 15 || s.Line("args[1]") != 13 {
		t.Fatalf("search = %+v", s)
	}
	if f := byName["files"]; f.Line("args[2]") != 20 || f.Line("nope") != f.Source.Line {
		t.Fatalf("files lines = %+v", f.Lines)
	}
}

func TestParseConfigClaudeJSON(t *testing.T) {
	data := `{
  "numStartups": 12,
  "mcpServers": {
    "global.docs": {"type": "http", "url": "https://docs.example.test/mcp",
      "headers": {"Authorization": "Bearer ${DOCS_TOKEN}"}}
  },
  "projects": {
    "/home/u/app": {
      "history": [{"display": "fix the bug"}],
      "mcpServers": {
        "db": {"command": "uvx", "args": ["db-mcp==1.0.0", 5432, true], "env": {"PORT": 5432}}
      }
    },
    "/home/u/empty": {"history": []}
  }
}`
	servers, err := parseConfig([]byte(data), "~/.claude.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 {
		t.Fatalf("servers = %+v", servers)
	}
	g, db := servers[0], servers[1]
	if g.Name != "global.docs" || g.Scope != "" || g.URL == "" || g.Type != "http" || g.Source.Line != 4 || g.Line("headers.Authorization") != 5 {
		t.Fatalf("global = %+v", g)
	}
	if db.Name != "db" || db.Scope != "/home/u/app" || db.Source.Line != 11 ||
		!reflect.DeepEqual(db.Args, []string{"db-mcp==1.0.0", "5432", "true"}) || db.Env["PORT"] != "5432" {
		t.Fatalf("db = %+v", db)
	}
	if !strings.Contains(db.Label(), "/home/u/app") {
		t.Fatalf("label %q", db.Label())
	}
}

func TestParseConfigErrors(t *testing.T) {
	for _, bad := range []string{
		``,
		`{"mcpServers": {`,
		`{"mcpServers": []}`,
		`{"mcpServers": {"x": {"args": "not-a-list"}}}`,
		`{"mcpServers": {"x": {"command": 5}}}`,
	} {
		if _, err := parseConfig([]byte(bad), "c.json"); err == nil {
			t.Errorf("%q accepted", bad)
		} else if !strings.Contains(err.Error(), "c.json") {
			t.Errorf("error %q does not name the file", err)
		}
	}
	if s, err := parseConfig([]byte(`{"theme": "dark"}`), "c.json"); err != nil || len(s) != 0 {
		t.Fatalf("no servers: %v %v", s, err)
	}
	big := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(big, make([]byte, maxConfigBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseConfig(big, "big.json"); err == nil {
		t.Fatal("oversized config accepted")
	}
}

func TestJSONLinesArraysAndNesting(t *testing.T) {
	lines, err := jsonLines([]byte("{\n\"a\": [\n1,\n{\"b\":\n2}],\n\"c\": {}\n}"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{
		pathKey("a"): 2, pathKey("a", "[0]"): 3, pathKey("a", "[1]"): 4,
		pathKey("a", "[1]", "b"): 4, pathKey("c"): 6,
	}
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("lines = %v", lines)
	}
}
