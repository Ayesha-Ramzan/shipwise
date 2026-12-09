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
}

// DefaultGuardDeps are the real ones.
func DefaultGuardDeps() GuardDeps {
	return GuardDeps{
		FolderScanners: func() []engine.Scanner {
			return []engine.Scanner{scanners.NewGuardSemgrep(), scanners.NewGuardOSV()}
		},
		Home:      os.UserHomeDir,
		ConfigDir: os.UserConfigDir,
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

type guardRun struct {
	ctx     context.Context
	deps    GuardDeps
	timeout time.Duration
	home    string
	results []engine.Result
	listed  []string // configs found, for the header
	folders []folderTarget
	seen    map[string]bool
}

// Guard implements `shipwise guard [target]`. It reads configs and source text, runs the Guard
// rule pack and OSV over local folders, and never executes anything from the target.
func Guard(ctx context.Context, args []string, deps GuardDeps, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("guard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "terminal", "report format: terminal or json")
	output := fs.String("output", "", "write the report to this file instead of stdout")
	online := fs.Bool("online", false, "ask the npm/PyPI registry about launched packages (sends package names only)")
	timeout := fs.Duration("timeout", engine.DefaultTimeout, "per-check time limit; a check that runs longer is reported as not checked")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "shipwise guard: expected at most one target, got %d\n", fs.NArg())
		return ExitUsage
	}
	if *format != "terminal" && *format != "json" {
		fmt.Fprintf(stderr, "shipwise guard: --format must be terminal or json, got %q\n", *format)
		return ExitUsage
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "shipwise guard: --timeout must be positive")
		return ExitUsage
	}
	deps.Registry.Online = *online
	g := &guardRun{ctx: ctx, deps: deps, timeout: *timeout, seen: map[string]bool{}}
	g.home, _ = deps.Home()

	cwd, err := os.Getwd()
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
	} else {
		target := fs.Arg(0)
		if packageTarget(target) {
			fmt.Fprintf(stderr, "shipwise guard: package and git targets (%s) are not supported yet (planned); download it yourself and pass the folder\n", target)
			return ExitUsage
		}
		info, err := os.Stat(target)
		if err != nil {
			fmt.Fprintf(stderr, "shipwise guard: %q is not a readable file or folder\n", target)
			return ExitUsage
		}
		abs, _ := filepath.Abs(target)
		if info.IsDir() {
			project = detect.Detect(abs)
			g.addFolder(abs, "")
		} else {
			project.Root = abs
			g.checkConfigs([]configFile{explicitConfig(abs, filepath.Clean(target))})
		}
	}
	g.checkFolders()

	return g.render(project, *format, *output, stdout, stderr)
}

// packageTarget reports targets that name something to download (G2b), not a local path.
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
	var all []guard.ServerEntry
	type entry struct {
		s    guard.ServerEntry
		base string
	}
	var entries []entry
	for _, c := range cfgs {
		servers, err := guard.ParseConfig(c.path, c.display)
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
			findings = append(findings, guard.CheckServerConfig(s)...)
			base := c.base
			if s.Scope != "" {
				base = s.Scope
			}
			entries = append(entries, entry{s, base})
			all = append(all, s)
		}
		g.results = append(g.results, result("guard-config ("+c.display+")", findings, nil, engine.CategorySecurity, engine.CategoryConfig))
	}
	if len(all) == 0 {
		return
	}
	g.packageAge(all)
	if len(all) > 1 {
		g.results = append(g.results, engine.Result{
			Tool: "guard-tool-shadowing", Status: engine.StatusNotChecked,
			Reason:     "tool lists need static extraction, planned",
			Categories: []engine.Category{engine.CategorySecurity},
		})
	}
	var unchecked []string
	for _, e := range entries {
		if why := g.serverCode(e.s, e.base); why != "" {
			unchecked = append(unchecked, e.s.Label()+": "+why)
		}
	}
	if len(unchecked) > 0 {
		g.results = append(g.results, engine.Result{
			Tool: "guard-server-code", Status: engine.StatusNotChecked,
			Reason:     "server code not checked for " + strings.Join(unchecked, "; "),
			Categories: []engine.Category{engine.CategorySecurity},
		})
	}
}

// packageAge folds the per-server package-age results into one check. Servers that do not run a
// registry package are not counted; with none, the check does not apply and is left out.
func (g *guardRun) packageAge(servers []guard.ServerEntry) {
	var findings []engine.Finding
	var reasons []string
	applicable := false
	for _, s := range servers {
		r := guard.CheckPackageAge(g.ctx, s, g.deps.Registry)
		if !r.Applicable {
			continue
		}
		applicable = true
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
func (g *guardRun) serverCode(s guard.ServerEntry, base string) string {
	if s.Command == "" {
		return "remote server, its code is not available"
	}
	if l, ok := guard.ParseLaunch(s); ok {
		return fmt.Sprintf("runs the %s package %s; package targets are planned", l.Ecosystem, l.Name)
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
				return "runs a Python module; its code location is unknown"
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
		return "could not locate its source code from the command (a binary or an unknown launcher)"
	}
	p := script
	switch {
	case strings.HasPrefix(p, "~/") && g.home != "":
		p = filepath.Join(g.home, p[2:])
	case !filepath.IsAbs(p):
		if base == "" {
			return "its script path is relative and the agent's working directory is unknown"
		}
		p = filepath.Join(base, p)
	}
	if info, err := os.Stat(p); err != nil || !info.Mode().IsRegular() {
		return "its script " + g.short(p) + " was not found"
	}
	dir := filepath.Dir(p)
	if dir == filepath.Dir(dir) || (g.home != "" && samePath(dir, g.home)) {
		return "its script is directly in " + g.short(dir) + "; check the server's own folder with shipwise guard <folder>"
	}
	display := g.short(dir)
	if base != "" {
		if rel, err := filepath.Rel(base, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			display = filepath.ToSlash(rel)
		}
	}
	g.addFolder(dir, display)
	return ""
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
		if r, ok := checkSourceText(t.dir); ok {
			rs = append(rs, r)
		}
		if sk, err := guard.CheckSkills(t.dir); err != nil {
			rs = append(rs, engine.Result{Tool: "guard-skills", Status: engine.StatusNotChecked, Reason: err.Error()})
		} else if sk.Files > 0 || len(sk.NotChecked) > 0 {
			rs = append(rs, result("guard-skills", sk.Findings, sk.NotChecked, engine.CategorySecurity))
		}
		rs = append(rs, engine.RunWithTimeout(g.ctx, engine.Project{Root: t.dir}, g.deps.FolderScanners(), g.timeout)...)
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
	if format == "json" {
		if err := report.JSON(out, project, g.results, card, report.Options{}); err != nil {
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
			fmt.Fprintf(&b, "dangerous-capability and exfiltration checks did not run: %s\n\n", strings.Join(s, "; "))
		}
		if len(g.listed) > 0 {
			b.WriteString("Agent configs checked:\n")
			for _, l := range g.listed {
				fmt.Fprintf(&b, "  - %s\n", l)
			}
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
