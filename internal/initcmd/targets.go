package initcmd

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/skillpack"
)

// agent describes where one coding agent keeps its MCP config, skills and rules. Paths were taken
// from each agent's docs on 2026-12-09; kb/modules/agent.md lists them with the sources.
type agent struct {
	name     string
	binary   string   // on PATH means installed
	homeDirs []string // relative to $HOME; any existing one means installed
	projDirs []string // relative to the project; any existing one means the project uses it
	plan     func(p *planner)
}

const (
	cursorHeader   = "---\ndescription: Shipwise rules - scan after changes, report not_checked, verify every fix\nalwaysApply: true\n---\n\n"
	windsurfHeader = "---\ntrigger: always_on\n---\n\n"
)

var agents = []agent{
	{
		name: "claude", binary: "claude", homeDirs: []string{".claude"}, projDirs: []string{".claude"},
		plan: func(p *planner) {
			p.jsonServer(p.proj(".mcp.json"))
			p.skills(p.proj(".claude", "skills"))
			p.rules(p.proj("CLAUDE.md"), "")
		},
	},
	{
		name: "cursor", binary: "cursor", homeDirs: []string{".cursor"}, projDirs: []string{".cursor"},
		plan: func(p *planner) {
			p.jsonServer(p.proj(".cursor", "mcp.json"))
			p.rules(p.proj(".cursor", "rules", "shipwise.mdc"), cursorHeader)
		},
	},
	{
		name: "codex", binary: "codex", homeDirs: []string{".codex"},
		plan: func(p *planner) {
			p.tomlServer(p.codexConfig())
			p.skills(p.proj(".agents", "skills"))
			p.rules(p.proj("AGENTS.md"), "")
		},
	},
	{
		name: "windsurf", binary: "windsurf", homeDirs: []string{filepath.Join(".codeium", "windsurf")}, projDirs: []string{".windsurf"},
		plan: func(p *planner) {
			p.jsonServer(p.home(".codeium", "windsurf", "mcp_config.json"))
			p.skills(p.proj(".agents", "skills"))
			p.rules(p.proj(".windsurf", "rules", "shipwise.md"), windsurfHeader)
		},
	},
	{
		name: "gemini", binary: "gemini", homeDirs: []string{".gemini"}, projDirs: []string{".gemini"},
		plan: func(p *planner) {
			p.jsonServer(p.proj(".gemini", "settings.json"))
			p.rules(p.proj("GEMINI.md"), "")
		},
	},
}

func agentNames() []string {
	names := make([]string, len(agents))
	for i, a := range agents {
		names[i] = a.name
	}
	return names
}

// detect says whether an agent looks installed, and why.
func (a agent) detect(o Options) (bool, string) {
	if a.name == "codex" && o.CodexHome != "" && isDir(o.CodexHome) {
		return true, "$CODEX_HOME"
	}
	if a.binary != "" && o.LookPath != nil {
		if path, err := o.LookPath(a.binary); err == nil {
			return true, path
		}
	}
	for _, d := range a.homeDirs {
		if o.Home != "" && isDir(filepath.Join(o.Home, d)) {
			return true, "~/" + filepath.ToSlash(d)
		}
	}
	for _, d := range a.projDirs {
		if isDir(filepath.Join(o.Project, d)) {
			return true, "./" + d
		}
	}
	return false, ""
}

func isDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

// Problem is a file init refused to change, with what the user can do instead.
type Problem struct {
	Agent, Path, Reason string
}

// Note is a file init looked at and left alone on purpose (already set up).
type Note struct {
	Agent, Path, Reason string
}

// planner collects the changes for the selected agents. Two agents may share a file (Codex and
// Windsurf both read .agents/skills); a later edit then applies on top of the planned content.
type planner struct {
	o        Options
	agent    string
	changes  []Change
	byPath   map[string]int
	problems []Problem
	notes    []Note
}

func (p *planner) proj(elem ...string) string {
	return filepath.Join(append([]string{p.o.Project}, elem...)...)
}

// home returns "" when the home directory is unknown; edit reports that as a problem.
func (p *planner) home(elem ...string) string {
	if p.o.Home == "" {
		return ""
	}
	return filepath.Join(append([]string{p.o.Home}, elem...)...)
}

// codexConfig is where Codex reads its config: $CODEX_HOME/config.toml, default ~/.codex/config.toml.
func (p *planner) codexConfig() string {
	if p.o.CodexHome != "" {
		return filepath.Join(p.o.CodexHome, "config.toml")
	}
	return p.home(".codex", "config.toml")
}

// edit plans one file change computed by f from the current (or already planned) content.
func (p *planner) edit(path, what string, f func(old []byte) ([]byte, error)) {
	if path == "" {
		p.problems = append(p.problems, Problem{p.agent, "~", what + ": home directory unknown"})
		return
	}
	// A symlink (e.g. CLAUDE.md -> AGENTS.md) is edited at its target: writing through rename
	// would replace the link itself with a copy.
	if info, err := os.Lstat(path); err == nil && info.Mode()&fs.ModeSymlink != 0 {
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			p.problems = append(p.problems, Problem{p.agent, path, what + ": broken symlink; left alone"})
			return
		}
		path = real
	}
	var old []byte
	exists, mode := false, fs.FileMode(0)
	i, planned := p.byPath[path]
	if planned {
		old = p.changes[i].New
	} else {
		info, err := os.Stat(path)
		switch {
		case err == nil && !info.Mode().IsRegular():
			p.problems = append(p.problems, Problem{p.agent, path, what + ": not a regular file; left alone"})
			return
		case err == nil:
			if old, err = os.ReadFile(path); err != nil {
				p.problems = append(p.problems, Problem{p.agent, path, what + ": " + err.Error()})
				return
			}
			exists, mode = true, info.Mode().Perm()
		case !errors.Is(err, fs.ErrNotExist):
			p.problems = append(p.problems, Problem{p.agent, path, what + ": " + err.Error()})
			return
		}
	}
	new, err := f(old)
	if errors.Is(err, errKept) {
		p.notes = append(p.notes, Note{p.agent, path, what + ": " + err.Error()})
		return
	}
	if err != nil {
		p.problems = append(p.problems, Problem{p.agent, path, what + ": file " + err.Error() + "; not changed"})
		return
	}
	if planned {
		p.changes[i].New = new
		return
	}
	if exists && string(new) == string(old) {
		p.notes = append(p.notes, Note{p.agent, path, what + ": already up to date"})
		return
	}
	p.byPath[path] = len(p.changes)
	p.changes = append(p.changes, Change{Agent: p.agent, Path: path, What: what, Old: old, New: new, Exists: exists, Mode: mode})
}

func (p *planner) jsonServer(path string) {
	p.edit(path, "MCP server", mergeJSONServer)
}

func (p *planner) tomlServer(path string) {
	p.edit(path, "MCP server", mergeTOMLServer)
}

func (p *planner) rules(path, header string) {
	block := skillpack.Rules()
	p.edit(path, "rules block", func(old []byte) ([]byte, error) { return mergeBlock(old, block, header) })
}

// skills installs every skill as <dir>/<name>/SKILL.md. These files belong to Shipwise, so a
// different existing copy is replaced, but only after the diff is shown and a backup is kept.
func (p *planner) skills(dir string) {
	for _, s := range skillpack.Skills() {
		content := s.Content
		p.edit(filepath.Join(dir, s.Name, "SKILL.md"), "skill "+s.Name, func([]byte) ([]byte, error) { return content, nil })
	}
}

// display shortens a path for output: relative to the project, or ~ for the home directory.
func display(o Options, path string) string {
	if rel, err := filepath.Rel(o.Project, path); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	if o.Home != "" {
		if rel, err := filepath.Rel(o.Home, path); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.Join("~", rel)
		}
	}
	return path
}
