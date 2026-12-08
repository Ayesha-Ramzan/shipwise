package initcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// serverName is the key Shipwise registers under in every agent's MCP config.
const serverName = "shipwise"

// server is the MCP server entry. A struct, not a map, so the keys come out in this order.
type server struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

var shipwiseServer = server{Command: "shipwise", Args: []string{"mcp"}}

// errKept means the file already registers a server named shipwise. It is left alone, even if the
// entry differs from ours: the user may have pointed it at a specific binary on purpose.
var errKept = errors.New("already has a shipwise server entry; kept as is")

// mergeJSONServer adds mcpServers.shipwise to a JSON config. It never re-encodes the user's file:
// the entry is inserted as text at the position the decoder reports, so key order, formatting and
// every other server stay byte-identical. Invalid JSON (including JSON with comments) is refused.
func mergeJSONServer(old []byte) ([]byte, error) {
	if len(bytes.TrimSpace(old)) == 0 {
		out, err := json.MarshalIndent(map[string]any{"mcpServers": map[string]server{serverName: shipwiseServer}}, "", "  ")
		return append(out, '\n'), err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(old, &top); err != nil {
		return nil, fmt.Errorf("is not a plain JSON object (comments and trailing commas are not supported): %v", err)
	}
	if raw, ok := top["mcpServers"]; ok {
		var servers map[string]json.RawMessage
		if err := json.Unmarshal(raw, &servers); err != nil || servers == nil {
			return nil, errors.New(`has an "mcpServers" value that is not an object`)
		}
		if _, ok := servers[serverName]; ok {
			return old, errKept
		}
	}

	dec := json.NewDecoder(bytes.NewReader(old))
	if _, err := dec.Token(); err != nil { // the top-level '{', checked by Unmarshal above
		return nil, err
	}
	topOpen, topEmpty := int(dec.InputOffset()), !dec.More()
	serversOpen, serversEmpty, found := 0, false, 0
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if key == "mcpServers" {
			found++
			if _, err := dec.Token(); err != nil { // its '{'
				return nil, err
			}
			serversOpen, serversEmpty = int(dec.InputOffset()), !dec.More()
			for dec.More() { // skip the object's members to stay in step
				if _, err := dec.Token(); err != nil {
					return nil, err
				}
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return nil, err
				}
			}
			if _, err := dec.Token(); err != nil { // its '}'
				return nil, err
			}
			continue
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, err
		}
	}
	if found > 1 {
		return nil, errors.New(`has "mcpServers" more than once`)
	}

	unit := indentUnit(old)
	var at int
	var insert string
	if found == 1 {
		at = serversOpen
		insert = "\n" + unit + unit + entryJSON(unit+unit, unit)
		if serversEmpty {
			insert += "\n" + unit
		} else {
			insert += ","
		}
	} else {
		at = topOpen
		insert = "\n" + unit + `"mcpServers": {` + "\n" + unit + unit + entryJSON(unit+unit, unit) + "\n" + unit + "}"
		if topEmpty {
			insert += "\n"
		} else {
			insert += ","
		}
	}
	out := make([]byte, 0, len(old)+len(insert))
	out = append(append(append(out, old[:at]...), insert...), old[at:]...)

	// Belt and braces: the result must parse and contain our entry.
	var check struct {
		MCPServers map[string]server `json:"mcpServers"`
	}
	if err := json.Unmarshal(out, &check); err != nil || check.MCPServers[serverName].Command != shipwiseServer.Command {
		return nil, errors.New("could not be merged safely")
	}
	return out, nil
}

// entryJSON is `"shipwise": {...}` indented to sit at prefix.
func entryJSON(prefix, unit string) string {
	b, _ := json.MarshalIndent(shipwiseServer, prefix, unit)
	return fmt.Sprintf("%q: %s", serverName, b)
}

// indentUnit guesses the file's indentation from its first indented line; two spaces otherwise.
func indentUnit(b []byte) string {
	for _, line := range strings.Split(string(b), "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed != "" && len(trimmed) < len(line) {
			return line[:len(line)-len(trimmed)]
		}
	}
	return "  "
}

// TOML keys may be bare or quoted: mcp_servers, "mcp_servers" and 'mcp_servers' are the same key.
const (
	tomlServersKey = `(?:"mcp_servers"|'mcp_servers'|mcp_servers)`
	tomlOurKey     = `(?:"shipwise"|'shipwise'|shipwise)`
)

var (
	tomlTable     = regexp.MustCompile(`(?m)^\s*\[\s*` + tomlServersKey + `\s*\.\s*` + tomlOurKey + `\s*\]`)
	tomlDotted    = regexp.MustCompile(`(?m)^\s*` + tomlServersKey + `\s*\.\s*` + tomlOurKey + `\s*[.=]`)
	tomlInline    = regexp.MustCompile(`(?m)^\s*` + tomlServersKey + `\s*=`)
	tomlServers   = regexp.MustCompile(`^` + tomlServersKey + `$`)
	tomlHeader    = regexp.MustCompile(`^\s*\[\s*([^\]]+?)\s*\]`)
	tomlServerKey = regexp.MustCompile(`^\s*` + tomlOurKey + `\s*[.=]`)
)

const tomlEntry = "[mcp_servers.shipwise]\ncommand = \"shipwise\"\nargs = [\"mcp\"]\n"

// mergeTOMLServer adds [mcp_servers.shipwise] to a Codex config.toml. There is no TOML parser in
// the standard library, so it only appends a new table, which is valid at the end of any valid
// TOML file, and refuses the cases where appending could break the file or define a key twice.
func mergeTOMLServer(old []byte) ([]byte, error) {
	s := string(old)
	if tomlTable.MatchString(s) || tomlDotted.MatchString(s) || inMCPServersTable(s) {
		return old, errKept
	}
	if tomlInline.MatchString(s) {
		return nil, errors.New("defines mcp_servers inline; add the shipwise server by hand")
	}
	if strings.Count(s, `"""`)%2 != 0 || strings.Count(s, `'''`)%2 != 0 {
		return nil, errors.New("has an unterminated multi-line string")
	}
	if strings.TrimSpace(s) == "" {
		return []byte(tomlEntry), nil
	}
	if !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return []byte(s + "\n" + tomlEntry), nil
}

// inMCPServersTable reports a `shipwise = {...}` key inside a plain [mcp_servers] table.
func inMCPServersTable(s string) bool {
	section := ""
	for _, line := range strings.Split(s, "\n") {
		if m := tomlHeader.FindStringSubmatch(line); m != nil {
			section = strings.TrimSpace(m[1])
			continue
		}
		if tomlServers.MatchString(section) && tomlServerKey.MatchString(line) {
			return true
		}
	}
	return false
}

// Markers around the rules block. Everything between them belongs to Shipwise and is replaced on
// every run; everything outside them is the user's and is never touched.
const (
	markerStart = "<!-- shipwise:start -->"
	markerEnd   = "<!-- shipwise:end -->"
)

// mergeBlock puts the rules block between markers: replaced in place when present, appended
// otherwise. header starts a file that does not exist yet (e.g. Cursor's .mdc frontmatter).
func mergeBlock(old []byte, block, header string) ([]byte, error) {
	s := string(old)
	wrapped := markerStart + "\n" + block + markerEnd + "\n"
	ns, ne := strings.Count(s, markerStart), strings.Count(s, markerEnd)
	switch {
	case ns == 0 && ne == 0:
		if strings.TrimSpace(s) == "" {
			return []byte(header + wrapped), nil
		}
		return []byte(strings.TrimRight(s, "\n") + "\n\n" + wrapped), nil
	case ns == 1 && ne == 1 && strings.Index(s, markerStart) < strings.Index(s, markerEnd):
		i, j := strings.Index(s, markerStart), strings.Index(s, markerEnd)+len(markerEnd)
		rest := strings.TrimPrefix(s[j:], "\n")
		return []byte(s[:i] + wrapped + rest), nil
	}
	return nil, fmt.Errorf("has unbalanced %s / %s markers; fix or remove them", markerStart, markerEnd)
}
