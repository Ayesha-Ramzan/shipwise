package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/guard"
	"github.com/Ayesha-Ramzan/shipwise/internal/detect"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/mcp"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
	"github.com/Ayesha-Ramzan/shipwise/internal/scanners"
)

// GuardDeps are the parts of `shipwise guard` that touch the machine beyond the target: the
// folder scanners (semgrep, OSV) and where the user's configs live. Tests replace them.
type GuardDeps struct {
	FolderScanners func() []engine.Scanner
	Registry       guard.RegistryOptions // Online is set from --online
	Home           func() (string, error)
	ConfigDir      func() (string, error) // per-OS user config dir (Claude Desktop lives below it)
	Getwd          func() (string, error)
	ResolvePath    func(string) (string, error) // optional restriction for config and script paths
	ProjectOnly    bool
	InspectArchive func(context.Context, string, string) error
	LiveList       liveListFunc // starts a server in the sandbox; --live only
}

// DefaultGuardDeps are the real ones.
func DefaultGuardDeps() GuardDeps {
	return GuardDeps{
		FolderScanners: func() []engine.Scanner {
			return []engine.Scanner{scanners.NewGuardSemgrep(), scanners.NewGuardOSV()}
		},
		Home:           os.UserHomeDir,
		ConfigDir:      os.UserConfigDir,
		Getwd:          os.Getwd,
		InspectArchive: guard.InspectArchive,
	}
}

// configFile is one agent config to check.
type configFile struct {
	path    string
	display string // name used in findings and output; never more than the path
	// base resolves relative script paths of its servers; "" when the agent's working directory
	// is unknown (user-level configs).
	base string
	// scope keeps only ~/.claude.json entries of the user scope and this project ("" keeps all).
	scope string
}

// folderTarget is a local MCP server or skill folder to check.
type folderTarget struct{ dir, display string }

type guardServer struct {
	entry  guard.ServerEntry
	base   string
	dir    string
	checks []engine.Result
}

type guardRun struct {
	ctx       context.Context
	deps      GuardDeps
	timeout   time.Duration
	home      string
	results   []engine.Result
	listed    []string // configs found, for the header
	servers   []guardServer
	folders   []folderTarget
	seen      map[string]bool
	live      bool                // --live: start each stdio server once for tools/list
	liveTools map[string][]string // tool names from the live listings, by server name
}

// Guard implements `shipwise guard [target]`. It reads configs and source text, runs the Guard
// rule pack and OSV over local folders, and never executes anything from the target.
func Guard(ctx context.Context, args []string, deps GuardDeps, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "lock" {
		return guardLock(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("guard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "terminal", "report format: terminal, json, html, markdown or sarif")
	output := fs.String("output", "", "write the report to this file instead of stdout")
	online := fs.Bool("online", false, "allow package metadata and source archive downloads (sends target names only)")
	live := fs.Bool("live", false, "start each configured stdio server once in a sandbox (no network, read-only project) to list its tools; never calls a tool (Linux)")
	timeout := fs.Duration("timeout", engine.DefaultTimeout, "per-check time limit; a check that runs longer is reported as not checked")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "shipwise guard: expected at most one target, got %d\n", fs.NArg())
		return ExitUsage
	}
	if reportRenderer(*format) == nil {
		fmt.Fprintf(stderr, "shipwise guard: --format must be terminal, json, html, markdown or sarif, got %q\n", *format)
		return ExitUsage
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "shipwise guard: --timeout must be positive")
		return ExitUsage
	}
	deps.Registry.Online = *online
	ctx = engine.WithScanOptions(ctx, engine.ScanOptions{Offline: !*online})
	g := &guardRun{ctx: ctx, deps: deps, timeout: *timeout, seen: map[string]bool{}, live: *live}
	g.home, _ = deps.Home()

	getwd := deps.Getwd
	if getwd == nil {
		getwd = os.Getwd
	}
	cwd, err := getwd()
	if err != nil {
		fmt.Fprintf(stderr, "shipwise guard: %v\n", err)
		return ExitUsage
	}
	project := engine.Project{Root: cwd}
	if fs.NArg() == 0 {
		cfgs := g.discover(cwd)
		if len(cfgs) == 0 && *format == "terminal" {
			fmt.Fprintln(stdout, "No agent config found (.mcp.json, .cursor/mcp.json, ~/.claude.json, Claude Desktop). Pass a config file or a server/skill folder: shipwise guard <target>")
			return ExitOK
		}
		g.checkConfigs(cfgs)
		if len(cfgs) == 0 {
			g.results = append(g.results, result("guard-config", nil, []string{"no agent config found"}, engine.CategoryConfig))
		}
	} else {
		target := fs.Arg(0)
		if packageTarget(target) {
			if !*online {
				fmt.Fprintln(stderr, "shipwise guard: package and Git targets require --online to download source; pass a local folder for an offline scan")
				return ExitUsage
			}
			return g.scanArchive(target, *format, *output, stdout, stderr)
		}
		abs := target
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(cwd, abs)
		}
		info, err := os.Stat(abs)
		if err != nil {
			fmt.Fprintf(stderr, "shipwise guard: %q is not a readable file or folder\n", target)
			return ExitUsage
		}
		if info.IsDir() {
			project = detect.Detect(abs)
			g.addFolder(abs, "")
		} else {
			if !info.Mode().IsRegular() {
				fmt.Fprintln(stderr, "shipwise guard: expected a regular config file or directory")
				return ExitUsage
			}
			project.Root = abs
			g.checkConfigs([]configFile{explicitConfig(abs, filepath.Clean(target))})
		}
	}
	g.checkFolders()

	return g.render(project, *format, *output, stdout, stderr)
}

func (g *guardRun) scanArchive(target, format, output string, stdout, stderr io.Writer) int {
	dir, err := os.MkdirTemp("", "shipwise-guard-")
	if err != nil {
		fmt.Fprintf(stderr, "shipwise guard: create temporary folder: %v\n", err)
		return ExitUsage
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(g.ctx, g.timeout)
	defer cancel()
	inspect := g.deps.InspectArchive
	if inspect == nil {
		inspect = guard.InspectArchive
	}
	if err := inspect(ctx, target, dir); err != nil {
		fmt.Fprintf(stderr, "shipwise guard: cannot inspect source archive: %v\n", err)
		return ExitUsage
	}
	project := detect.Detect(dir)
	project.Root = target
	g.addFolder(dir, "")
	g.checkFolders()
	return g.render(project, format, output, stdout, stderr)
}

// packageTarget reports targets that name something to download.
func packageTarget(t string) bool {
	for _, p := range []string{"npm:", "pypi:", "git+", "git@", "git:", "http://", "https://", "ssh://"} {
		if strings.HasPrefix(strings.ToLower(t), p) {
			return true
		}
	}
	return false
}

// discover lists the known agent configs for this project and user that exist. A config that is
// missing is not listed; one that exists but cannot be parsed is reported by checkConfigs.
func (g *guardRun) discover(cwd string) []configFile {
	var out []configFile
	add := func(c configFile) {
		// Only a missing config is left out. One that exists but cannot be reached (a folder
		// without permission) is kept, so ParseConfig's error reports it as not_checked.
		if info, err := os.Stat(c.path); !errors.Is(err, fs.ErrNotExist) && (err != nil || !info.IsDir()) {
			out = append(out, c)
		}
	}
	add(configFile{path: filepath.Join(cwd, ".mcp.json"), display: ".mcp.json", base: cwd})
	add(configFile{path: filepath.Join(cwd, ".cursor", "mcp.json"), display: ".cursor/mcp.json", base: cwd})
	if g.deps.ProjectOnly {
		return out
	}
	if g.home != "" {
		add(configFile{path: filepath.Join(g.home, ".claude.json"), display: "~/.claude.json", scope: cwd})
	}
	if dir, err := g.deps.ConfigDir(); err == nil && dir != "" {
		p := filepath.Join(dir, "Claude", "claude_desktop_config.json")
		add(configFile{path: p, display: g.short(p)})
	}
	return out
}

// explicitConfig is a config file the user named. Relative script paths of project configs are
// relative to the project (the file's folder, or the parent of .cursor/).
func explicitConfig(abs, display string) configFile {
	c := configFile{path: abs, display: filepath.ToSlash(display)}
	switch filepath.Base(abs) {
	case ".claude.json", "claude_desktop_config.json":
		// user-level: the agent's working directory is unknown; project entries carry Scope.
	default:
		c.base = filepath.Dir(abs)
		if filepath.Base(c.base) == ".cursor" {
			c.base = filepath.Dir(c.base)
		}
	}
	return c
}

func (g *guardRun) checkConfigs(cfgs []configFile) {
	for _, c := range cfgs {
		var servers []guard.ServerEntry
		var err error
		if g.deps.ResolvePath != nil {
			c.path, err = g.deps.ResolvePath(c.path)
		}
		if err == nil {
			info, statErr := os.Stat(c.path)
			switch {
			case statErr != nil:
				err = statErr
			case !info.Mode().IsRegular():
				err = errors.New("expected a regular file")
			default:
				servers, err = guard.ParseConfig(c.path, c.display)
			}
		}
		if err != nil {
			g.listed = append(g.listed, c.display+": could not be read")
			g.results = append(g.results, engine.Result{
				Tool: "guard-config (" + c.display + ")", Status: engine.StatusNotChecked,
				Reason: "cannot read this config: " + err.Error(),
			})
			continue
		}
		other := 0
		if c.scope != "" {
			kept := servers[:0]
			for _, s := range servers {
				if s.Scope == "" || samePath(s.Scope, c.scope) {
					kept = append(kept, s)
				} else {
					other++
				}
			}
			servers = kept
		}
		line := fmt.Sprintf("%s: %d MCP server(s)", c.display, len(servers))
		if other > 0 {
			line += fmt.Sprintf(" (%d more of other projects not checked; pass the file to check all)", other)
		}
		g.listed = append(g.listed, line)
		if len(servers) == 0 {
			continue
		}
		var findings []engine.Finding
		for _, s := range servers {
			serverFindings := guard.CheckServerConfig(s)
			findings = append(findings, serverFindings...)
			base := c.base
			if s.Scope != "" {
				base = s.Scope
			}
			g.servers = append(g.servers, guardServer{entry: s, base: base,
				checks: []engine.Result{result("guard-config", serverFindings, nil, engine.CategorySecurity, engine.CategoryConfig)}})
		}
		g.results = append(g.results, result("guard-config ("+c.display+")", findings, nil, engine.CategorySecurity, engine.CategoryConfig))
	}
	if len(g.servers) == 0 {
		return
	}
	g.packageAge()
	var unchecked []string
	for i := range g.servers {
		s := &g.servers[i]
		dir, why := g.serverCode(s.entry, s.base)
		s.dir = dir
		if why != "" {
			s.checks = append(s.checks, result("guard-server-code", nil, []string{why}, engine.CategorySecurity))
			unchecked = append(unchecked, s.entry.Label()+": "+why)
		}
	}
	if len(unchecked) > 0 {
		g.results = append(g.results, engine.Result{
			Tool: "guard-server-code", Status: engine.StatusNotChecked,
			Reason:     "server code not checked for " + strings.Join(unchecked, "; "),
			Categories: []engine.Category{engine.CategorySecurity},
		})
	}
	g.checkLive()
	if len(g.servers) > 1 {
		g.toolShadowing()
	}
}

// toolShadowing compares the tool names of all configured servers. The names come from each
// server's source and reviewed tools.json; a server whose names are unknown is reported as not
// checked, never as having no tools. The same server listed in two configs is compared once.
func (g *guardRun) toolShadowing() {
	var entries []guard.ServerEntry
	tools := map[string][]string{}
	seen := map[string]bool{}
	var unknown []string
	for _, s := range g.servers {
		key := s.entry.Name + "\x00" + s.entry.Command + "\x00" + strings.Join(s.entry.Args, "\x00") + "\x00" + s.entry.URL
		if seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, s.entry)
		live := g.liveTools[s.entry.Name]
		var names []string
		if s.dir != "" {
			var notes []string
			names, notes = guard.ToolNames(s.dir)
			unknown = append(unknown, notes...)
		} else if len(live) == 0 {
			unknown = append(unknown, s.entry.Label()+": its code is not local, so its tool names are unknown")
			continue
		}
		if len(names) == 0 && len(live) == 0 {
			unknown = append(unknown, s.entry.Label()+": no tool names found in its source")
			continue
		}
		tools[s.entry.Name] = append(append(tools[s.entry.Name], names...), live...)
	}
	r := result("guard-tool-shadowing", guard.CheckToolShadowing(entries, tools), unknown, engine.CategorySecurity)
	g.results = append(g.results, r)
	for i := range g.servers {
		g.servers[i].checks = append(g.servers[i].checks, r)
	}
}

// packageAge folds the per-server package-age results into one check. Servers that do not run a
// registry package are not counted; with none, the check does not apply and is left out.
func (g *guardRun) packageAge() {
	var findings []engine.Finding
	var reasons []string
	applicable := false
	for i := range g.servers {
		s := &g.servers[i]
		r := guard.CheckPackageAge(g.ctx, s.entry, g.deps.Registry)
		if !r.Applicable {
			continue
		}
		applicable = true
		s.checks = append(s.checks, engine.Result{Tool: "guard-package-age", Status: r.Status, Reason: r.Reason, Findings: r.Findings})
		findings = append(findings, r.Findings...)
		if r.Status == engine.StatusNotChecked {
			reasons = append(reasons, r.Reason)
		}
	}
	if applicable {
		g.results = append(g.results, result("guard-package-age", findings, uniq(reasons), engine.CategorySecurity))
	}
}

// interpreters run a script given as an argument; the script's folder is the server's code.
var interpreters = map[string]bool{"node": true, "nodejs": true, "bun": true, "deno": true, "python": true, "python3": true, "py": true, "tsx": true, "ts-node": true}

// serverCode queues the local folder of a server's code, or says why its code is not checked.
// Nothing here prints a server's args or env: they can hold secrets.
func (g *guardRun) serverCode(s guard.ServerEntry, base string) (dir, reason string) {
	if s.Command == "" {
		return "", "remote server, its code is not available"
	}
	if l, ok := guard.ParseLaunch(s); ok {
		return "", fmt.Sprintf("runs the %s package %s; scan its source with shipwise guard --online", l.Ecosystem, l.Name)
	}
	name := strings.TrimSuffix(path.Base(strings.ReplaceAll(s.Command, `\`, "/")), ".exe")
	// Only the script itself counts: the first non-flag argument of an interpreter, or a command
	// that is a script path. Later arguments are data (a database, a notes folder), and scanning
	// their folder would read the user's files into the report.
	script := ""
	switch {
	case interpreters[name] || strings.HasPrefix(name, "python3."):
		for i, a := range s.Args {
			if a == "-m" {
				return "", "runs a Python module; its code location is unknown"
			}
			if strings.HasPrefix(a, "-") || (i == 0 && a == "run" && (name == "deno" || name == "bun")) {
				continue
			}
			script = a
			break
		}
	case strings.ContainsAny(s.Command, `/\`):
		script = s.Command
	}
	if script == "" || !textExts[strings.ToLower(filepath.Ext(script))] {
		return "", "could not locate its source code from the command (a binary or an unknown launcher)"
	}
	p := script
	switch {
	case strings.HasPrefix(p, "~/") && g.home != "":
		p = filepath.Join(g.home, p[2:])
	case !filepath.IsAbs(p):
		if base == "" {
			return "", "its script path is relative and the agent's working directory is unknown"
		}
		p = filepath.Join(base, p)
	}
	if g.deps.ResolvePath != nil {
		resolved, err := g.deps.ResolvePath(p)
		if err != nil {
			return "", "its script is unavailable inside the allowed roots"
		}
		p = resolved
	}
	if info, err := os.Stat(p); err != nil || !info.Mode().IsRegular() {
		return "", "its script " + g.short(p) + " was not found"
	}
	dir = filepath.Dir(p)
	if dir == filepath.Dir(dir) || (g.home != "" && samePath(dir, g.home)) {
		return "", "its script is directly in " + g.short(dir) + "; check the server's own folder with shipwise guard <folder>"
	}
	display := g.short(dir)
	if base != "" {
		if rel, err := filepath.Rel(base, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			display = filepath.ToSlash(rel)
		}
	}
	g.addFolder(dir, display)
	return dir, ""
}

func (g *guardRun) addFolder(dir, display string) {
	if !g.seen[dir] {
		g.seen[dir] = true
		g.folders = append(g.folders, folderTarget{dir, display})
	}
}

// checkFolders runs the folder checks. With display set (a server found through a config), tool
// names, finding files and IDs carry the folder, so two servers with an index.js stay apart.
func (g *guardRun) checkFolders() {
	for _, t := range g.folders {
		var rs []engine.Result
		if r, ok := guard.CheckToolLock(t.dir); ok {
			rs = append(rs, r)
		}
		if r, ok := checkSourceText(t.dir); ok {
			rs = append(rs, r)
		}
		ctx, cancel := context.WithTimeout(g.ctx, g.timeout)
		capabilities, err := guard.CheckCapabilitiesContext(ctx, t.dir)
		cancel()
		if err != nil {
			capabilities.Status, capabilities.Reason = engine.StatusNotChecked, err.Error()
		}
		rs = append(rs, capabilities)
		if capabilities.Status == engine.StatusFail && capabilities.Reason != "" {
			rs = append(rs, result("guard-builtin-coverage", nil, []string{capabilities.Reason}, engine.CategorySecurity))
		}
		if sk, err := guard.CheckSkills(t.dir); err != nil {
			rs = append(rs, engine.Result{Tool: "guard-skills", Status: engine.StatusNotChecked, Reason: err.Error()})
		} else if sk.Files > 0 || len(sk.NotChecked) > 0 {
			rs = append(rs, result("guard-skills", sk.Findings, sk.NotChecked, engine.CategorySecurity))
		}
		rs = append(rs, engine.RunWithTimeout(g.ctx, engine.Project{Root: t.dir}, g.deps.FolderScanners(), g.timeout)...)
		for i := range g.servers {
			if g.servers[i].dir == t.dir {
				g.servers[i].checks = append(g.servers[i].checks, rs...)
			}
		}
		for _, r := range rs {
			if t.display != "" {
				r.Tool += " (" + t.display + ")"
				for i := range r.Findings {
					f := &r.Findings[i]
					f.Location.File = path.Join(t.display, f.Location.File)
					f.ID += "|" + t.display
				}
			}
			g.results = append(g.results, r)
		}
	}
}

func guardLock(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("guard lock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: shipwise guard lock [path]\nWrites a lock for the reviewed tools.json in path (default: current directory).")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	root := "."
	switch fs.NArg() {
	case 0:
	case 1:
		root = fs.Arg(0)
	default:
		fs.Usage()
		return ExitUsage
	}
	dest, err := guard.WriteToolLock(filepath.Join(root, guard.ToolManifest))
	if err != nil {
		fmt.Fprintf(stderr, "shipwise guard lock: %v\n", err)
		return ExitUsage
	}
	fmt.Fprintf(stdout, "Tool fingerprints written to %s\n", dest)
	return ExitOK
}

// result is a check outcome: findings fail it; otherwise anything not checked makes it
// not_checked (a pass would claim files nobody read); otherwise it passes.
func result(tool string, findings []engine.Finding, notChecked []string, areas ...engine.Category) engine.Result {
	r := engine.Result{Tool: tool, Status: engine.StatusPass, Findings: findings, Categories: areas}
	if r.Findings == nil {
		r.Findings = []engine.Finding{}
	}
	if len(notChecked) > 0 {
		r.Reason = strings.Join(firstN(notChecked, 5), "; ")
		if len(notChecked) > 5 {
			r.Reason += fmt.Sprintf(" (and %d more)", len(notChecked)-5)
		}
	}
	switch {
	case len(findings) > 0:
		r.Status = engine.StatusFail
	case len(notChecked) > 0:
		r.Status = engine.StatusNotChecked
	}
	return r
}

// Source text the agent may read (tool names, descriptions, prompts) lives in the code and in
// the package/tool manifests. Data files (other JSON, YAML) are not checked: CheckText prints
// what a base64 blob decodes to, and in a data file that is often a credential. README and other
// docs are for people (they discuss attacks in plain words); SKILL.md is checked by CheckSkills.
var textExts = map[string]bool{".js": true, ".mjs": true, ".cjs": true, ".jsx": true, ".ts": true, ".mts": true, ".cts": true, ".tsx": true, ".py": true, ".go": true}

var textManifests = map[string]bool{"package.json": true, "server.json": true, "manifest.json": true}

var textSkipDirs = map[string]bool{"node_modules": true, ".git": true, ".venv": true, "venv": true, "__pycache__": true}

const (
	maxTextFileBytes = 1 << 20
	maxTextFiles     = 5000
)

// checkSourceText runs guard.CheckText (check 1: hidden instructions, invisible Unicode, blobs)
// over the folder's source files. ok=false when the folder has no such files.
func checkSourceText(root string) (engine.Result, bool) {
	const tool = "guard-text"
	var findings []engine.Finding
	var notChecked []string
	files := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel := filepath.ToSlash(strings.TrimPrefix(strings.TrimPrefix(p, root), string(filepath.Separator)))
		if err != nil {
			if p == root {
				return err
			}
			notChecked = append(notChecked, fmt.Sprintf("%s: %v", rel, err))
			return nil
		}
		if d.IsDir() {
			if p != root && textSkipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !textExts[strings.ToLower(filepath.Ext(p))] && !textManifests[d.Name()] {
			return nil
		}
		if !d.Type().IsRegular() {
			notChecked = append(notChecked, rel+": not a regular file (symlinks are not followed)")
			return nil
		}
		if files == maxTextFiles {
			return fmt.Errorf("more than %d source files", maxTextFiles)
		}
		data, err := readCapped(p, maxTextFileBytes)
		if err != nil {
			notChecked = append(notChecked, fmt.Sprintf("%s: %v", rel, err))
			return nil
		}
		files++
		findings = append(findings, guard.CheckText(engine.Location{File: rel, Line: 1}, "source "+path.Base(rel), string(data))...)
		return nil
	})
	if err != nil {
		return engine.Result{Tool: tool, Status: engine.StatusNotChecked, Reason: err.Error(), Categories: []engine.Category{engine.CategorySecurity}}, true
	}
	if files == 0 && len(notChecked) == 0 {
		return engine.Result{}, false
	}
	return result(tool, findings, notChecked, engine.CategorySecurity), true
}

func readCapped(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return data, nil
}

func (g *guardRun) render(project engine.Project, format, output string, stdout, stderr io.Writer) int {
	card := engine.Score(g.results)
	var grades []report.GuardServer
	for _, server := range g.servers {
		grades = append(grades, report.GradeGuardServer(server.entry.Label(), server.entry.Source.File, server.checks))
	}
	out, color := stdout, format == "terminal" && wantColor(stdout)
	if output != "" {
		f, err := os.Create(output)
		if err != nil {
			fmt.Fprintf(stderr, "shipwise guard: cannot write report: %v\n", err)
			return ExitUsage
		}
		defer f.Close()
		out, color = f, false
	}
	if format != "terminal" {
		if err := reportRenderer(format)(out, project, g.results, card, report.Options{GuardServers: grades}); err != nil {
			fmt.Fprintf(stderr, "shipwise guard: writing report: %v\n", err)
			return ExitUsage
		}
	} else {
		var b strings.Builder
		// Guard's most important checks; a missing semgrep must not hide in the not-checked list.
		var semgrep []string
		for _, r := range g.results {
			if strings.HasPrefix(r.Tool, "guard-semgrep") && r.Status == engine.StatusNotChecked {
				semgrep = append(semgrep, r.Reason)
			}
		}
		if s := uniq(semgrep); len(s) > 0 {
			fmt.Fprintf(&b, "Semgrep Guard rules did not run: %s\n\n", strings.Join(s, "; "))
		}
		if len(g.listed) > 0 {
			b.WriteString("Agent configs checked:\n")
			for _, l := range g.listed {
				fmt.Fprintf(&b, "  - %s\n", l)
			}
			b.WriteString("\n")
		}
		for _, server := range grades {
			fmt.Fprintf(&b, "Server %s (%s): grade %s, %d of %d known checks pass\n",
				server.Name, server.Config, server.Grade, server.Score.Pass, server.Score.Total)
			for _, skipped := range server.NotChecked {
				fmt.Fprintf(&b, "  - %s not checked: %s\n", skipped.Tool, skipped.Reason)
			}
		}
		if len(grades) > 0 {
			b.WriteString("\n")
		}
		io.WriteString(out, b.String())
		if err := report.Terminal(out, project, g.results, card, report.Options{Color: color}); err != nil {
			fmt.Fprintf(stderr, "shipwise guard: writing report: %v\n", err)
			return ExitUsage
		}
		ran, findings := 0, 0
		for _, r := range g.results {
			if r.Status != engine.StatusNotChecked {
				ran++
			}
			findings += len(r.Findings)
		}
		if findings == 0 && ran > 0 {
			fmt.Fprintf(out, "\nNo known issues found in %d checks.\n", ran)
		}
	}
	if output != "" {
		fmt.Fprintf(stdout, "Report written to %s\n", output)
	}
	for _, r := range g.results {
		for _, f := range r.Findings {
			if f.Severity >= engine.SeverityHigh {
				return ExitFindings
			}
		}
	}
	return ExitOK
}

// short abbreviates the home directory as ~ in displayed paths.
func (g *guardRun) short(p string) string {
	if g.home != "" {
		if rel, err := filepath.Rel(g.home, p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(filepath.Join("~", rel))
		}
	}
	return filepath.ToSlash(p)
}

func samePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if a == b {
		return true
	}
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && ra == rb
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func firstN(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

// runMCPGuard scopes discovery and paths found inside configs to the server's configured roots.
func runMCPGuard(ctx context.Context, roots mcp.Roots, dir, target string, timeout time.Duration, stdout, stderr io.Writer) int {
	deps := DefaultGuardDeps()
	deps.Getwd = func() (string, error) { return dir, nil }
	deps.ResolvePath = roots.ResolveEntry
	deps.ProjectOnly = true
	args := []string{"--format", "json", "--timeout", timeout.String()}
	if target != "" {
		args = append(args, "--", target)
	}
	return Guard(ctx, args, deps, stdout, stderr)
}
