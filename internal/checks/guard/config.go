package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// ServerEntry is one MCP server from an agent config file.
type ServerEntry struct {
	Name    string            // key under mcpServers
	Scope   string            // ~/.claude.json: the project path for projects.<path>.mcpServers; "" otherwise
	Command string            // stdio servers
	Args    []string          // stdio servers
	Env     map[string]string // values as written (a "${VAR}" reference is kept literally)
	URL     string            // http/sse servers
	Type    string            // "stdio", "http", "sse" when given
	Headers map[string]string // http/sse servers
	Source  engine.Location   // the config file and the line of the server's name
	// Lines maps parts of the entry to their line: "command", "url", "args[2]", "env.KEY",
	// "headers.Authorization". Missing parts fall back to Source.Line.
	Lines map[string]int
}

// Line returns the line of a part of the entry (see Lines).
func (s ServerEntry) Line(part string) int {
	if l := s.Lines[part]; l > 0 {
		return l
	}
	return s.Source.Line
}

// At returns a location in the config file for a part of the entry.
func (s ServerEntry) At(part string) engine.Location {
	return engine.Location{File: s.Source.File, Line: s.Line(part)}
}

// Label names the server in titles: its name, plus the project for a ~/.claude.json project entry.
func (s ServerEntry) Label() string {
	if s.Scope != "" {
		return fmt.Sprintf("%q (project %s)", s.Name, s.Scope)
	}
	return fmt.Sprintf("%q", s.Name)
}

// maxConfigBytes bounds a config file: ~/.claude.json also holds history and project state and can
// grow to megabytes, but never near this.
const maxConfigBytes = 64 << 20

// ParseConfig reads the MCP servers from an agent config: .mcp.json, .cursor/mcp.json,
// claude_desktop_config.json (all "mcpServers") or ~/.claude.json ("mcpServers" and
// "projects.<path>.mcpServers"). display is the file name used in findings. A file that is not
// valid JSON, or whose server entries have the wrong shape, is an error: the caller reports the
// config as not_checked with that reason, never as clean. A valid file without servers returns
// none.
func ParseConfig(path, display string) ([]ServerEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", display, maxConfigBytes)
	}
	return parseConfig(data, display)
}

type configFile struct {
	MCPServers map[string]json.RawMessage `json:"mcpServers"`
	Projects   map[string]struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
	} `json:"projects"`
}

func parseConfig(data []byte, display string) ([]ServerEntry, error) {
	var cfg configFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON or not an MCP config: %v", display, err)
	}
	lines, err := jsonLines(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", display, err)
	}
	var out []ServerEntry
	add := func(scope string, prefix []string, servers map[string]json.RawMessage) error {
		for _, name := range sortedNames(servers) {
			s, err := parseServer(servers[name])
			if err != nil {
				return fmt.Errorf("%s: server %q: %v", display, name, err)
			}
			base := append(append([]string{}, prefix...), name)
			s.Name, s.Scope = name, scope
			s.Source = engine.Location{File: display, Line: lines[pathKey(base...)]}
			s.Lines = partLines(lines, base, s)
			out = append(out, s)
		}
		return nil
	}
	if err := add("", []string{"mcpServers"}, cfg.MCPServers); err != nil {
		return nil, err
	}
	projects := make([]string, 0, len(cfg.Projects))
	for p := range cfg.Projects {
		projects = append(projects, p)
	}
	sort.Strings(projects)
	for _, p := range projects {
		if err := add(p, []string{"projects", p, "mcpServers"}, cfg.Projects[p].MCPServers); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func sortedNames(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type rawServer struct {
	Command string                     `json:"command"`
	Args    []json.RawMessage          `json:"args"`
	Env     map[string]json.RawMessage `json:"env"`
	URL     string                     `json:"url"`
	Type    string                     `json:"type"`
	Headers map[string]json.RawMessage `json:"headers"`
}

func parseServer(raw json.RawMessage) (ServerEntry, error) {
	var r rawServer
	if err := json.Unmarshal(raw, &r); err != nil {
		return ServerEntry{}, err
	}
	s := ServerEntry{Command: r.Command, URL: r.URL, Type: r.Type}
	for _, a := range r.Args {
		s.Args = append(s.Args, scalar(a))
	}
	s.Env = scalars(r.Env)
	s.Headers = scalars(r.Headers)
	return s, nil
}

// scalar turns a JSON value into the string the agent would pass: strings unquoted, numbers and
// booleans as written.
func scalar(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return string(bytes.TrimSpace(raw))
}

func scalars(m map[string]json.RawMessage) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = scalar(v)
	}
	return out
}

func partLines(lines map[string]int, base []string, s ServerEntry) map[string]int {
	at := func(parts ...string) int { return lines[pathKey(append(append([]string{}, base...), parts...)...)] }
	out := map[string]int{"command": at("command"), "url": at("url")}
	for i := range s.Args {
		out[fmt.Sprintf("args[%d]", i)] = at("args", fmt.Sprintf("[%d]", i))
	}
	for k := range s.Env {
		out["env."+k] = at("env", k)
	}
	for k := range s.Headers {
		out["headers."+k] = at("headers", k)
	}
	return out
}

// pathKey joins JSON path parts with NUL: server names and project paths may contain dots and
// slashes, so those cannot be separators.
func pathKey(parts ...string) string { return strings.Join(parts, "\x00") }

// jsonLines walks the JSON tokens and records the line of every object key and array element,
// keyed by pathKey (array elements as "[i]"). For a duplicated key the last occurrence wins, as
// it does for encoding/json.
func jsonLines(data []byte) (map[string]int, error) {
	type frame struct {
		array bool
		key   string // object: the current key
		index int    // array: the next element index
		isKey bool   // object: the next string token is a key
	}
	lines := map[string]int{}
	lineAt := func(off int64) int { return 1 + bytes.Count(data[:off], []byte{'\n'}) }
	dec := json.NewDecoder(bytes.NewReader(data))
	var stack []frame
	path := func(last string) string {
		parts := make([]string, 0, len(stack)+1)
		for _, f := range stack[:len(stack)-1] {
			if f.array {
				parts = append(parts, fmt.Sprintf("[%d]", f.index-1))
			} else {
				parts = append(parts, f.key)
			}
		}
		return pathKey(append(parts, last)...)
	}
	// valueStarted is called for every value: it records array elements and flips an object back
	// to expecting a key.
	valueStarted := func(off int64) {
		if len(stack) == 0 {
			return
		}
		top := &stack[len(stack)-1]
		if top.array {
			lines[path(fmt.Sprintf("[%d]", top.index))] = lineAt(off)
			top.index++
		} else {
			top.isKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return lines, nil
		}
		if err != nil {
			return nil, err
		}
		off := dec.InputOffset()
		if len(stack) > 0 && !stack[len(stack)-1].array && stack[len(stack)-1].isKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			top := &stack[len(stack)-1]
			top.key, top.isKey = tok.(string), false
			lines[path(top.key)] = lineAt(off)
			continue
		}
		switch tok {
		case json.Delim('{'):
			valueStarted(off)
			stack = append(stack, frame{isKey: true})
		case json.Delim('['):
			valueStarted(off)
			stack = append(stack, frame{array: true})
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		default:
			valueStarted(off)
		}
	}
}
