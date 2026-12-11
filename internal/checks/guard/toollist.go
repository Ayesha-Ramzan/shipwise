package guard

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/srcwalk"
)

// toolSourceExts are the files where an MCP server declares its tools. They are read as text with
// the shared lexer, so a tool name in a comment or a docstring is not mistaken for one.
var toolSourceExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".jsx": true,
	".ts": true, ".mts": true, ".cts": true, ".tsx": true,
	".py": true, ".go": true,
}

// ToolNames extracts the tool names a local MCP server declares, from its source and, when
// present, its reviewed tools.json. It is a static read: nothing is executed. A name it cannot
// see (a list built at runtime, a remote server) is simply absent, so callers must treat an empty
// result as "unknown", never as "no tools".
func ToolNames(root string) (names []string, notes []string) {
	collected, err := srcwalk.Collect(root, func(name string) bool {
		return toolSourceExts[strings.ToLower(filepath.Ext(name))] || name == ToolManifest
	})
	if err != nil {
		return nil, []string{err.Error()}
	}
	notes = append(notes, collected.Notes...)
	set := map[string]bool{}
	for _, f := range collected.Files {
		if filepath.Base(f.Rel) == ToolManifest {
			for _, n := range manifestToolNames(f.Data) {
				set[n] = true
			}
			continue
		}
		var toks []lex.Tok
		if strings.EqualFold(filepath.Ext(f.Rel), ".py") {
			toks = lex.Py(string(f.Data))
		} else {
			// The JS tokenizer also separates Go comments and strings well enough for the
			// identifier/string patterns below; Go has no lexer of its own here.
			toks = lex.JS(string(f.Data))
		}
		add := func(n string) {
			if n = strings.TrimSpace(n); n != "" {
				set[n] = true
			}
		}
		extractToolNames(toks, add)
	}
	names = make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, notes
}

// manifestToolNames reads the names from a tools/list export ({tools: [{name, ...}]}).
func manifestToolNames(data []byte) []string {
	var snapshot struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if json.Unmarshal(data, &snapshot) != nil {
		return nil
	}
	var out []string
	for _, t := range snapshot.Tools {
		out = append(out, t.Name)
	}
	return out
}

// jsToolCalls are the SDK methods whose first argument is a tool name.
var jsToolCalls = map[string]bool{
	"tool": true, "registerTool": true, "addTool": true, "defineTool": true, "createTool": true,
}

// extractToolNames pulls tool names out of one file's tokens. It recognizes the common MCP SDK
// shapes, not every way a name can be built; a miss is a gap, not a pass.
func extractToolNames(toks []lex.Tok, add func(string)) {
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch {
		// JS/TS: server.tool("name", ...), server.registerTool("name", ...)
		case t.Kind == lex.Ident && jsToolCalls[t.Text] &&
			i+2 < len(toks) && toks[i+1].IsPunct("(") && toks[i+2].Kind == lex.Str:
			add(toks[i+2].Text)
		// JS/TS: tools: [{ name: "x", ... }]
		case t.IsIdent("tools") && i+2 < len(toks) && toks[i+1].IsPunct(":") && toks[i+2].IsPunct("["):
			toolsArray(toks, i+2, add)
		// Python: @mcp.tool / @mcp.tool() / @mcp.tool(name="x"), the function name is the tool
		case t.IsIdent("tool") && i > 0 && (toks[i-1].IsPunct("@") || toks[i-1].IsPunct(".")):
			pyToolDecorator(toks, i, add)
		// Python: Tool(name="x", ...) / types.Tool(name="x")
		case t.IsIdent("Tool") && i+1 < len(toks) && toks[i+1].IsPunct("("):
			end := matchParen(toks, i+1)
			if n, ok := keywordString(toks[i+1:end], "name"); ok {
				add(n)
			}
		// Go: &sdk.Tool{ Name: "x", ... }
		case t.IsIdent("Tool") && i+1 < len(toks) && toks[i+1].IsPunct("{"):
			toolStruct(toks, i+1, add)
		// Go: mcp.NewTool("x", ...)
		case t.IsIdent("NewTool") && i+2 < len(toks) && toks[i+1].IsPunct("(") && toks[i+2].Kind == lex.Str:
			add(toks[i+2].Text)
		}
	}
}

// toolsArray reads name: "x" from the object elements of a tools array starting at open.
func toolsArray(toks []lex.Tok, open int, add func(string)) {
	depth, obj := 0, 0
	for j := open; j < len(toks); j++ {
		switch {
		case toks[j].IsPunct("["):
			depth++
		case toks[j].IsPunct("]"):
			if depth--; depth == 0 {
				return
			}
		case toks[j].IsPunct("{"):
			obj++
		case toks[j].IsPunct("}"):
			obj--
		case depth == 1 && obj == 1 && toks[j].IsIdent("name") &&
			j+2 < len(toks) && toks[j+1].IsPunct(":") && toks[j+2].Kind == lex.Str:
			add(toks[j+2].Text)
		}
	}
}

// pyToolDecorator handles a @...tool decorator at index i.
func pyToolDecorator(toks []lex.Tok, i int, add func(string)) {
	j := i + 1
	if j < len(toks) && toks[j].IsPunct("(") {
		end := matchParen(toks, j)
		if n, ok := keywordString(toks[j:end], "name"); ok {
			add(n)
			return // an explicit name wins over the function name
		}
		j = end + 1
	}
	for k := j; k < len(toks) && k < j+100; k++ {
		if toks[k].IsIdent("def") && k+1 < len(toks) && toks[k+1].Kind == lex.Ident {
			add(toks[k+1].Text)
			return
		}
		if toks[k].IsPunct("@") || toks[k].IsPunct(";") {
			return
		}
	}
}

// toolStruct reads Name: "x" at the top level of a Go composite literal starting at open.
func toolStruct(toks []lex.Tok, open int, add func(string)) {
	depth := 0
	for j := open; j < len(toks); j++ {
		switch {
		case toks[j].IsPunct("{"):
			depth++
		case toks[j].IsPunct("}"):
			if depth--; depth == 0 {
				return
			}
		case depth == 1 && toks[j].IsIdent("Name") &&
			j+2 < len(toks) && toks[j+1].IsPunct(":") && toks[j+2].Kind == lex.Str:
			add(toks[j+2].Text)
		}
	}
}

// matchParen returns the index of the ")" matching the "(" at open, or len(toks)-1.
func matchParen(toks []lex.Tok, open int) int {
	depth := 0
	for j := open; j < len(toks); j++ {
		switch {
		case toks[j].IsPunct("("):
			depth++
		case toks[j].IsPunct(")"):
			if depth--; depth == 0 {
				return j
			}
		}
	}
	return len(toks) - 1
}

// keywordString returns the string value of key="..." (or key: "...") in toks.
func keywordString(toks []lex.Tok, key string) (string, bool) {
	for j := 0; j+2 < len(toks); j++ {
		if toks[j].IsIdent(key) && (toks[j+1].IsPunct("=") || toks[j+1].IsPunct(":")) && toks[j+2].Kind == lex.Str {
			return toks[j+2].Text, true
		}
	}
	return "", false
}
