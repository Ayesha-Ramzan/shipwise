package cli

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/baseline"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/crosslayer"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/fixproof"
)

// baselineReport is the baseline part of `shipwise test` output. Status is pass only when every
// generated test ran and passed and the test files were written to the project.
type baselineReport struct {
	Status      engine.CheckStatus `json:"status"`
	Reason      string             `json:"reason,omitempty"`
	Agent       string             `json:"agent,omitempty"`
	Routes      []crosslayer.Route `json:"routes,omitempty"`
	Pages       []baseline.Page    `json:"pages,omitempty"`
	Notes       []string           `json:"notes,omitempty"`
	Files       []string           `json:"files,omitempty"`
	AgentOutput string             `json:"agent_output,omitempty"`
}

// baselineHooks are test hooks for the agent CLI lookup/runner; nil means the real ones.
var baselineHooks struct {
	lookPath func(string) (string, error)
	runAgent func(context.Context, string, []string, time.Duration) fixproof.RunResult
}

func baselineLookPath(name string) (string, error) {
	if baselineHooks.lookPath != nil {
		return baselineHooks.lookPath(name)
	}
	return exec.LookPath(name)
}

func baselineRunAgent(ctx context.Context, dir string, argv []string, timeout time.Duration) fixproof.RunResult {
	if baselineHooks.runAgent != nil {
		return baselineHooks.runAgent(ctx, dir, argv, timeout)
	}
	return fixproof.RunCommand(ctx, dir, timeout, argv...)
}

type baselineOptions struct {
	root         string
	agent        string
	yes          bool
	timeout      time.Duration
	agentTimeout time.Duration
	stdin        io.Reader
	promptOut    io.Writer
}

type baselineOutcome struct {
	report   baselineReport
	steps    []fixproof.Step // nil = keep the existing tests output
	exit     int             // -1 = decide from steps/report as usual
	usageErr string
}

func runBaseline(ctx context.Context, o baselineOptions) baselineOutcome {
	out := baselineOutcome{exit: -1}
	out.report.Status = engine.StatusNotChecked
	fail := func(reason string) baselineOutcome {
		out.report.Status = engine.StatusFail
		out.report.Reason = reason
		out.exit = ExitFindings
		return out
	}
	root, err := filepath.EvalSymlinks(o.root)
	if err != nil {
		return fail(fmt.Sprintf("resolving the project: %v", err))
	}
	o.root = root
	if fixproof.Pending(o.root, journalDir) {
		out.usageErr = "a previous fix was interrupted before it finished; run `shipwise fix --recover` first"
		return out
	}
	d, err := baseline.Discover(ctx, o.root)
	if err != nil {
		return fail(fmt.Sprintf("discovering routes and pages: %v", err))
	}
	out.report.Routes = d.Routes
	out.report.Pages = d.Pages
	out.report.Notes = d.Notes
	if len(d.Routes)+len(d.Pages) == 0 {
		out.report.Reason = "no routes or pages found to test"
		return out
	}

	// Resolve the coding agent CLI. Only known non-interactive CLIs are run.
	var agent baseline.Agent
	if o.agent != "" {
		a, ok := baseline.LookupAgent(o.agent)
		if !ok {
			out.usageErr = fmt.Sprintf("unknown --agent %q (choose from %s)", o.agent, strings.Join(baseline.AgentNames(), ", "))
			return out
		}
		if _, err := baselineLookPath(a.Binary); err != nil {
			out.usageErr = fmt.Sprintf("agent %q (%s) was not found on PATH; install it or choose another --agent", a.Name, a.Binary)
			return out
		}
		agent = a
	} else {
		a, ok := baseline.DetectAgent(baselineLookPath)
		if !ok {
			out.usageErr = fmt.Sprintf("no supported coding agent CLI found on PATH (tried %s); install one or pass --agent", agentBinaries())
			return out
		}
		agent = a
	}
	out.report.Agent = agent.Name

	if !o.yes {
		msg := fmt.Sprintf("Baseline tests: no existing tests found.\n"+
			"Discovered: %d backend route(s), %d frontend page(s).\n"+
			"Agent: %s\n"+
			"Shipwise will copy the project to a temporary directory, ask the agent to write tests there, run the test suite in the copy, "+
			"and write only test files (and package.json scripts.test if needed) to this project if every test runs and passes. "+
			"The agent can read the copied project and may use its configured model provider.\n"+
			"Run the baseline agent? [y/N] ", len(d.Routes), len(d.Pages), agent.Name)
		if !baselineConfirm(o.stdin, o.promptOut, msg) {
			out.report.Status = engine.StatusNotChecked
			out.report.Reason = "declined; nothing was changed"
			out.exit = ExitFindings
			return out
		}
	}

	origFP, err := fingerprintTree(ctx, o.root)
	if err != nil {
		return fail(fmt.Sprintf("reading the project: %v", err))
	}
	tmp, err := os.MkdirTemp("", "shipwise-baseline-")
	if err != nil {
		return fail(fmt.Sprintf("creating a temporary copy: %v", err))
	}
	defer os.RemoveAll(tmp)
	if err := fixproof.CopyTree(ctx, o.root, tmp); err != nil {
		return fail(fmt.Sprintf("copying the project: %v", err))
	}
	copiedFP, err := fingerprintTree(ctx, tmp)
	if err != nil {
		return fail(fmt.Sprintf("reading the temporary copy: %v", err))
	}

	prompt := baseline.Prompt(d)
	res := baselineRunAgent(ctx, tmp, agent.Argv(prompt), o.agentTimeout)
	if reason := agentFailureReason(agent, res, o.agentTimeout); reason != "" {
		if len(res.Output) > 0 {
			out.report.AgentOutput = clipString(string(res.Output), 2000)
		}
		return fail(reason)
	}

	copyFP, err := fingerprintTree(ctx, tmp)
	if err != nil {
		return fail(fmt.Sprintf("reading the generated files: %v", err))
	}
	changes, err := diffTrees(o.root, tmp, origFP, copiedFP, copyFP)
	if err != nil {
		return fail(fmt.Sprintf("comparing the generated files: %v", err))
	}
	allowed, reject := validateBaselineChanges(changes)
	if reject != "" {
		return fail(reject)
	}

	var patch []byte
	paths := make([]string, 0, len(allowed))
	for _, ch := range allowed {
		part := fixproof.UnifiedDiff(ch.Path, ch.Old, ch.New)
		if len(part) == 0 {
			continue
		}
		if len(patch)+len(part) > maxPatch {
			return fail("generated baseline tests are too large to apply")
		}
		patch = append(patch, part...)
		paths = append(paths, ch.Path)
	}
	if len(patch) == 0 {
		return fail("agent did not produce an applicable test diff")
	}

	steps := fixproof.RunTestSuites(ctx, tmp, o.timeout)
	if len(steps) == 0 {
		steps = []fixproof.Step{{Name: "tests", Status: engine.StatusNotChecked, Reason: "no supported suite detected", Passed: -1, Failed: -1}}
	}
	if ctx.Err() != nil {
		out.steps = steps
		return fail("cancelled")
	}
	gateReason := ""
	testsPassed := 0
	for _, s := range steps {
		if s.Status == engine.StatusPass {
			testsPassed += max(0, s.Passed)
			continue
		}
		gateReason = fmt.Sprintf("%s %s", s.Name, s.Status)
		if s.Reason != "" {
			gateReason += " (" + s.Reason + ")"
		}
		break
	}
	if gateReason == "" && testsPassed == 0 {
		gateReason = "no passing test cases were reported"
	}
	if gateReason != "" {
		out.steps = steps
		return fail("baseline tests did not run and pass: " + gateReason)
	}

	// The proof must describe the source and test files that will exist after applying the diff.
	out.steps = steps
	if after, err := fingerprintTree(ctx, tmp); err != nil || !maps.Equal(copyFP, after) {
		return fail("the test run changed the verification inputs; nothing was written")
	}
	if after, err := fingerprintTree(ctx, o.root); err != nil || !maps.Equal(origFP, after) {
		return fail("the project changed during verification; nothing was written")
	}

	undo, err := fixproof.Apply(ctx, o.root, patch, fixproof.ApplyOptions{AllowDirty: true, JournalDir: journalDir})
	if errors.Is(err, fixproof.ErrRestoreFailed) {
		out.steps = steps
		out.report.Status = engine.StatusFail
		out.report.Reason = fmt.Sprintf("%v (run `shipwise fix --recover`)", err)
		out.exit = ExitRestoreFailed
		return out
	}
	if err != nil {
		out.steps = steps
		return fail(fmt.Sprintf("writing baseline tests: %v", err))
	}
	if err := undo.Commit(); err != nil {
		out.steps = steps
		out.report.Files = paths
		if errors.Is(err, fixproof.ErrJournalLeft) {
			out.report.Status = engine.StatusPass
			out.report.Reason = err.Error()
			out.exit = ExitRestoreFailed
			return out
		}
		return fail(fmt.Sprintf("keeping baseline tests: %v", err))
	}
	out.steps = steps
	out.report.Status = engine.StatusPass
	out.report.Files = paths
	out.exit = -1
	return out
}

func agentBinaries() string {
	names := baseline.AgentNames()
	out := make([]string, 0, len(names))
	for _, n := range names {
		if a, ok := baseline.LookupAgent(n); ok {
			out = append(out, a.Binary)
		}
	}
	return strings.Join(out, ", ")
}

func baselineConfirm(in io.Reader, out io.Writer, question string) bool {
	if in == nil {
		fmt.Fprint(out, question)
		return false
	}
	return confirm(bufio.NewReader(in), out, question)
}

func agentFailureReason(agent baseline.Agent, res fixproof.RunResult, timeout time.Duration) string {
	switch {
	case res.Ctx != nil && errors.Is(res.Ctx, context.DeadlineExceeded):
		return fmt.Sprintf("agent %s timed out after %s", agent.Name, timeout)
	case res.Ctx != nil:
		return "cancelled"
	case errors.Is(res.Err, exec.ErrNotFound):
		return fmt.Sprintf("agent %s (%s) was not found on PATH", agent.Name, agent.Binary)
	case res.Err != nil:
		return fmt.Sprintf("agent %s crashed: %v", agent.Name, res.Err)
	case res.Exit != 0:
		return fmt.Sprintf("agent %s exited with code %d", agent.Name, res.Exit)
	}
	return ""
}

func clipString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return "…" + s[len(s)-max:]
}

// treeEntry is a small fingerprint of one file in a project tree; regular files are hashed so
// large projects are compared without holding every file in memory.
type treeEntry struct {
	kind   string // file, symlink, other
	size   int64
	mode   fs.FileMode
	sum    [sha256.Size]byte
	target string
}

// baselineSkipDirs are dependency, VCS, cache and build-output folders that are not generated
// tests; tests never go there.
var baselineSkipDirs = map[string]bool{
	".git": true, "node_modules": true, ".venv": true, "venv": true, "__pycache__": true,
	".pytest_cache": true, ".mypy_cache": true, ".ruff_cache": true, ".cache": true,
	".next": true, ".nuxt": true, ".turbo": true, "coverage": true, "dist": true,
	"build": true, "vendor": true, "target": true,
}

func fingerprintTree(ctx context.Context, root string) (map[string]treeEntry, error) {
	out := map[string]treeEntry{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if p == root {
			return nil
		}
		if d.IsDir() {
			if baselineSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			out[rel] = treeEntry{kind: "symlink", target: target}
		case info.Mode().IsRegular():
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			h := sha256.New()
			_, cpErr := io.Copy(h, f)
			closeErr := f.Close()
			if err := errors.Join(cpErr, closeErr); err != nil {
				return err
			}
			var sum [sha256.Size]byte
			copy(sum[:], h.Sum(nil))
			out[rel] = treeEntry{kind: "file", size: info.Size(), mode: info.Mode().Perm(), sum: sum}
		default:
			out[rel] = treeEntry{kind: "other"}
		}
		return nil
	})
	return out, err
}

type baselineChange struct {
	Path       string
	Existed    bool
	Deleted    bool
	NonRegular bool
	Old, New   []byte
}

type validatedChange struct {
	Path    string
	Existed bool
	Old     []byte
	New     []byte
}

func diffTrees(origRoot, copyRoot string, orig, copied, cp map[string]treeEntry) ([]baselineChange, error) {
	keys := make([]string, 0, len(orig)+len(cp))
	seen := map[string]bool{}
	for k := range orig {
		seen[k] = true
		keys = append(keys, k)
	}
	for k := range cp {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []baselineChange
	for _, rel := range keys {
		oe, ook := orig[rel]
		ce, cok := cp[rel]
		switch {
		case !cok:
			if !ook {
				continue
			}
			if oe.kind != "file" {
				if _, wasCopied := copied[rel]; wasCopied {
					out = append(out, baselineChange{Path: rel, Existed: true, NonRegular: true})
				}
				continue
			}
			oldData, err := os.ReadFile(filepath.Join(origRoot, filepath.FromSlash(rel)))
			if err != nil {
				return nil, err
			}
			out = append(out, baselineChange{Path: rel, Existed: true, Deleted: true, Old: oldData})
		case !ook:
			if ce.kind != "file" {
				out = append(out, baselineChange{Path: rel, NonRegular: true})
				continue
			}
			newData, err := os.ReadFile(filepath.Join(copyRoot, filepath.FromSlash(rel)))
			if err != nil {
				return nil, err
			}
			out = append(out, baselineChange{Path: rel, New: newData})
		case oe.kind == "file" && ce.kind == "file":
			if oe.mode != ce.mode {
				out = append(out, baselineChange{Path: rel, Existed: true, NonRegular: true})
				continue
			}
			if oe.size == ce.size && oe.sum == ce.sum {
				continue
			}
			oldData, err := os.ReadFile(filepath.Join(origRoot, filepath.FromSlash(rel)))
			if err != nil {
				return nil, err
			}
			newData, err := os.ReadFile(filepath.Join(copyRoot, filepath.FromSlash(rel)))
			if err != nil {
				return nil, err
			}
			out = append(out, baselineChange{Path: rel, Existed: true, Old: oldData, New: newData})
		case oe.kind == "symlink" && ce.kind == "symlink":
			// The copy normalizes links before the agent runs. Compare against that version.
			if ce != copied[rel] {
				out = append(out, baselineChange{Path: rel, Existed: true, NonRegular: true})
			}
		default:
			out = append(out, baselineChange{Path: rel, Existed: ook, NonRegular: true})
		}
	}
	return out, nil
}

// validateBaselineChanges keeps only new or modified test files, plus an existing package.json
// whose only change is scripts.test. Any other change rejects the whole baseline.
func validateBaselineChanges(changes []baselineChange) ([]validatedChange, string) {
	if len(changes) == 0 {
		return nil, "agent did not write any test files or a test script"
	}
	var allowed []validatedChange
	var reasons []string
	for _, ch := range changes {
		switch {
		case ch.NonRegular:
			reasons = append(reasons, fmt.Sprintf("agent changed non-regular file %s", ch.Path))
		case ch.Deleted:
			reasons = append(reasons, fmt.Sprintf("agent deleted %s; deletions are not kept", ch.Path))
		case filepath.Base(ch.Path) == "package.json":
			if !ch.Existed {
				reasons = append(reasons, "agent added package.json; only an existing package.json scripts.test may change")
				continue
			}
			if err := baseline.ValidatePackageJSON(ch.Old, ch.New); err != nil {
				reasons = append(reasons, fmt.Sprintf("%s: %v", ch.Path, err))
				continue
			}
			allowed = append(allowed, validatedChange{Path: ch.Path, Existed: true, Old: ch.Old, New: ch.New})
		case baseline.IsTestFile(ch.Path):
			if len(ch.New) == 0 {
				reasons = append(reasons, fmt.Sprintf("generated test file is empty: %s", ch.Path))
				continue
			}
			allowed = append(allowed, validatedChange{Path: ch.Path, Existed: ch.Existed, Old: ch.Old, New: ch.New})
		default:
			reasons = append(reasons, fmt.Sprintf("agent changed non-test file %s; only test files may be kept", ch.Path))
		}
	}
	if len(reasons) > 0 {
		if len(reasons) > 4 {
			reasons = append(reasons[:4], fmt.Sprintf("and %d more", len(reasons)-4))
		}
		return nil, strings.Join(reasons, "; ")
	}
	return allowed, ""
}

func printBaselineTest(w io.Writer, b baselineReport) {
	line := fmt.Sprintf("Baseline tests: %s — %d route(s), %d page(s)", b.Status, len(b.Routes), len(b.Pages))
	if b.Agent != "" {
		line += ", agent " + b.Agent
	}
	if b.Reason != "" {
		line += " (" + b.Reason + ")"
	}
	fmt.Fprintln(w, line)
	if len(b.Files) > 0 {
		fmt.Fprintf(w, "  files: %s\n", strings.Join(b.Files, ", "))
	}
	if b.Status != engine.StatusPass && b.AgentOutput != "" {
		for _, l := range lastLines(b.AgentOutput, 10) {
			fmt.Fprintln(w, "      │ "+l)
		}
	}
}
