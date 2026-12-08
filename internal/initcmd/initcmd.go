// Package initcmd implements `shipwise init`: it connects Shipwise to the coding agents the user
// already has (MCP server entry, skills, rules block). It never overwrites: configs are merged,
// every change is shown as a diff and needs approval, and each changed file is backed up first.
package initcmd

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/skillpack"
)

// Exit codes, matching internal/cli: 2 is a usage error; 1 means init could not do everything.
const (
	exitOK      = 0
	exitPartial = 1
	exitUsage   = 2
)

// Options are the environment init works in. Main fills them from the real one; tests use temp dirs.
type Options struct {
	Project string // project directory; skills, rules and project MCP configs go here
	Home    string // user's home; user-level configs (Windsurf) go here
	// CodexHome is $CODEX_HOME, where Codex reads config.toml; empty means ~/.codex.
	CodexHome string
	LookPath  func(string) (string, error)
	In        io.Reader // answers to the confirmation prompt
	Out       io.Writer
	Err       io.Writer
}

// Main runs `shipwise init [--agent list|all] [--dir path] [--dry-run] [--yes]`.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	home, _ := os.UserHomeDir()
	return Run(args, Options{Home: home, CodexHome: os.Getenv("CODEX_HOME"), LookPath: exec.LookPath, In: stdin, Out: stdout, Err: stderr})
}

// Run is Main with an explicit environment.
func Run(args []string, o Options) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(o.Err)
	agentFlag := fs.String("agent", "", "agents to set up: "+strings.Join(agentNames(), ", ")+" (comma-separated), or all; default: the ones detected")
	dir := fs.String("dir", ".", "project directory")
	dryRun := fs.Bool("dry-run", false, "show the changes, write nothing")
	yes := fs.Bool("yes", false, "apply without asking")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(o.Err, "shipwise init: unexpected argument %q\n", fs.Arg(0))
		return exitUsage
	}
	project, err := filepath.Abs(*dir)
	if err == nil && !isDir(project) {
		err = fmt.Errorf("%q is not a directory", *dir)
	}
	if err != nil {
		fmt.Fprintf(o.Err, "shipwise init: %v\n", err)
		return exitUsage
	}
	o.Project = project

	selected, code := selectAgents(*agentFlag, o)
	if selected == nil {
		return code
	}

	p := &planner{o: o, byPath: map[string]int{}}
	for _, a := range selected {
		p.agent = a.name
		a.plan(p)
	}
	report(o, p)
	if o.LookPath != nil {
		if _, err := o.LookPath("shipwise"); err != nil {
			fmt.Fprintln(o.Out, "Warning: shipwise is not on PATH, so the agents cannot start `shipwise mcp` until it is.")
		}
	}

	code = exitOK
	if len(p.problems) > 0 {
		code = exitPartial
	}
	if len(p.changes) == 0 {
		fmt.Fprintln(o.Out, "Nothing to change.")
		return code
	}
	if *dryRun {
		fmt.Fprintln(o.Out, "Dry run: nothing was written.")
		return code
	}
	if !*yes && !confirm(o, len(p.changes)) {
		fmt.Fprintln(o.Out, "Nothing was written.")
		return code
	}
	for _, c := range p.changes {
		backup, err := apply(c)
		if err != nil {
			fmt.Fprintf(o.Out, "  failed  %s: %v\n", display(o, c.Path), err)
			code = exitPartial
			continue
		}
		line := "  wrote   " + display(o, c.Path)
		if backup != "" {
			line += " (backup: " + display(o, backup) + ")"
		}
		fmt.Fprintln(o.Out, line)
	}
	return code
}

// selectAgents resolves --agent. A nil result means stop with the returned code.
func selectAgents(flagValue string, o Options) ([]agent, int) {
	if flagValue == "all" {
		return agents, exitOK
	}
	if flagValue != "" {
		var out []agent
		for _, name := range strings.Split(flagValue, ",") {
			name = strings.TrimSpace(name)
			i := slices.IndexFunc(agents, func(a agent) bool { return a.name == name })
			if i < 0 {
				fmt.Fprintf(o.Err, "shipwise init: unknown agent %q; use %s or all\n", name, strings.Join(agentNames(), ", "))
				return nil, exitUsage
			}
			if !slices.ContainsFunc(out, func(a agent) bool { return a.name == name }) {
				out = append(out, agents[i])
			}
		}
		return out, exitOK
	}
	var out []agent
	for _, a := range agents {
		if ok, why := a.detect(o); ok {
			fmt.Fprintf(o.Out, "Found %s (%s)\n", a.name, why)
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		fmt.Fprintf(o.Out, "No supported coding agent found. Choose one with --agent (%s, or all).\n", strings.Join(agentNames(), ", "))
		return nil, exitPartial
	}
	return out, exitOK
}

func report(o Options, p *planner) {
	for _, n := range p.notes {
		fmt.Fprintf(o.Out, "  keep    %s (%s, %s)\n", display(o, n.Path), n.Agent, n.Reason)
	}
	for _, pr := range p.problems {
		fmt.Fprintf(o.Out, "  REFUSED %s (%s, %s)\n", display(o, pr.Path), pr.Agent, pr.Reason)
	}
	if len(p.problems) > 0 {
		fmt.Fprintf(o.Out, "\nTo set up a refused file by hand: register an MCP server named %q with command %q and args %q;\n"+
			"for a rules file, add this block:\n\n%s\n%s%s\n", serverName, shipwiseServer.Command, shipwiseServer.Args, markerStart, skillpack.Rules(), markerEnd)
	}
	for _, c := range p.changes {
		fmt.Fprintf(o.Out, "\n# %s: %s\n", c.Agent, c.What)
		old := c.Old
		if !c.Exists {
			old = nil
		}
		fmt.Fprint(o.Out, unifiedDiff(display(o, c.Path), old, c.New))
	}
	if len(p.changes) > 0 {
		fmt.Fprintf(o.Out, "\n%d file(s) to write; each existing file is backed up to <file>.shipwise.bak first.\n", len(p.changes))
	}
}

func confirm(o Options, n int) bool {
	fmt.Fprintf(o.Out, "Apply these %d change(s)? [y/N] ", n)
	if o.In == nil {
		return false
	}
	line, _ := bufio.NewReader(o.In).ReadString('\n')
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
}
