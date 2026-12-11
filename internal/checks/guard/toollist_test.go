package guard

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func writeToolFile(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestToolNames(t *testing.T) {
	root := t.TempDir()
	writeToolFile(t, root, "server.js", `
const server = new McpServer({ name: "demo", version: "1.0.0" });
server.tool("read_file", "read a file", {}, async () => {});
server.registerTool("write_file", { description: "write" }, async () => {});
// server.tool("commented_out", ...) is not a tool
const config = { name: "not-a-tool", tools: [
  { name: "list_dir", inputSchema: { properties: { name: { type: "string" } } } },
] };
`)
	writeToolFile(t, root, "py/server.py", `
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("demo")

@mcp.tool()
def search(query: str) -> str:
    """@mcp.tool() def fake_in_docstring():"""
    return query

@mcp.tool(name="custom_name")
def ignored():
    pass

t = Tool(name="raw_tool", inputSchema={})
`)
	writeToolFile(t, root, "go/server.go", `
srv := sdk.NewServer()
sdk.AddTool(srv, &sdk.Tool{
	Name:        "go_tool",
	Description: "x",
}, handler)
_ = mcp.NewTool("new_go_tool", mcp.WithDescription("y"))
`)
	writeToolFile(t, root, "tools.json", `{"tools":[{"name":"manifest_tool","inputSchema":{}}]}`)
	writeToolFile(t, root, "README.md", `server.tool("not_source", ...)`)

	names, notes := ToolNames(root)
	want := []string{"custom_name", "go_tool", "list_dir", "manifest_tool", "new_go_tool", "raw_tool", "read_file", "search", "write_file"}
	if !slices.Equal(names, want) {
		t.Fatalf("ToolNames = %v, want %v (notes: %v)", names, want, notes)
	}
}

func TestToolNamesEmpty(t *testing.T) {
	root := t.TempDir()
	writeToolFile(t, root, "server.js", `console.log("no tools here");`)
	names, _ := ToolNames(root)
	if len(names) != 0 {
		t.Fatalf("ToolNames = %v, want none", names)
	}
}

func TestToolNamesUnreadableRoot(t *testing.T) {
	names, notes := ToolNames(filepath.Join(t.TempDir(), "missing"))
	if len(names) != 0 || len(notes) == 0 {
		t.Fatalf("ToolNames = %v, notes %v; want no names and a note", names, notes)
	}
}
