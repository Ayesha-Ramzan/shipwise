package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/guard"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/toolchain"
)

// GuardSemgrep runs the Shipwise Guard rule pack (internal/checks/guard/rules: dangerous
// capabilities and credential exfiltration) over an MCP server or skill folder. It is not
// registered for `shipwise scan`; `shipwise guard` runs it. The rules are local, so semgrep
// downloads nothing and sends nothing.
type GuardSemgrep struct {
	ensure ensureFunc
	run    runFunc
}

// NewGuardSemgrep returns the Guard rule-pack scanner. Like Semgrep, it needs a semgrep the user
// installed (SHIPWISE_USE_PATH_TOOLS=1); otherwise the result is not_checked.
func NewGuardSemgrep() *GuardSemgrep { return &GuardSemgrep{ensure: defaultEnsure, run: runArgv} }

func (g *GuardSemgrep) Name() string { return "guard-semgrep" }

// Applies always: a Guard target is checked whatever language detection found, and a target with
// no supported files is reported as not_checked by Scan.
func (g *GuardSemgrep) Applies(engine.Project) bool { return true }

// maxGuardTargets bounds the files passed on the command line. MCP servers and skills are small;
// a larger tree is reported as not_checked rather than checked in part.
const maxGuardTargets = 4000

var guardExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".jsx": true,
	".ts": true, ".mts": true, ".cts": true, ".tsx": true,
	".py": true, ".go": true,
}

// guardSkipDirs are dependency installs and VCS data: third-party code is the supply-chain
// check's job (OSV), not the capability rules'.
var guardSkipDirs = map[string]bool{
	".git": true, "node_modules": true, ".venv": true, "venv": true, "__pycache__": true,
}

// guardTargets lists the files to check, as absolute paths. Semgrep is given the files rather
// than the folder because, for a folder, it applies its default ignore list (tests/, *.min.js, …)
// and a package could hide its payload there; explicitly named files are always scanned.
// Symlinks are skipped so a package cannot point the scan outside itself.
func guardTargets(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err // an unreadable part of the target: the caller reports not_checked
		}
		if d.IsDir() {
			if path != root && guardSkipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || (!guardExts[filepath.Ext(path)] && d.Name() != "package.json") {
			return nil
		}
		if len(out) == maxGuardTargets {
			return fmt.Errorf("more than %d source files", maxGuardTargets)
		}
		out = append(out, path)
		return nil
	})
	return out, err
}

func (g *GuardSemgrep) Scan(ctx context.Context, p engine.Project) engine.Result {
	tool := g.Name()
	root, err := absRoot(p.Root)
	if err != nil {
		return notChecked(tool, "cannot resolve the target folder: %v", err)
	}
	targets, err := guardTargets(root)
	if err != nil {
		return notChecked(tool, "cannot list the files to check: %v", err)
	}
	if len(targets) == 0 {
		return notChecked(tool, "no JavaScript, TypeScript, Python, Go or package.json files to check")
	}
	bin, err := g.ensure(ctx, "semgrep")
	if errors.Is(err, toolchain.ErrNoVerifiedBuild) {
		return notChecked(tool, "%s", toolchain.Pins["semgrep"].InstallHint)
	}
	if err != nil {
		return notChecked(tool, "semgrep not available: %v", err)
	}
	tmp, err := os.MkdirTemp("", "shipwise-guard-*")
	if err != nil {
		return notChecked(tool, "cannot prepare the rule pack: %v", err)
	}
	defer os.RemoveAll(tmp)
	rules, err := guard.WriteRules(tmp)
	if err != nil {
		return notChecked(tool, "cannot prepare the rule pack: %v", err)
	}
	// --max-target-bytes=0: no size cut-off, so a large (e.g. bundled) file is not skipped.
	args := append([]string{
		"scan",
		"--config", rules,
		"--json",
		"--metrics=off",
		"--disable-version-check",
		"--quiet",
		"--max-target-bytes=0",
	}, targets...)
	stdout, stderr, code, err := g.run(ctx, command{bin: bin, args: args, dir: root})
	if err != nil {
		return notChecked(tool, "semgrep did not finish: %v", err)
	}
	if code != 0 {
		return notChecked(tool, "semgrep exited with code %d: %s", code, stderrTail(stderr))
	}
	findings, err := parseSemgrep(stdout, root)
	if err != nil {
		return notChecked(tool, "%v", err)
	}
	if missed := unscanned(stdout, root, targets); len(missed) > 0 {
		reason := fmt.Sprintf("semgrep did not check %d of %d files: %s", len(missed), len(targets), strings.Join(firstN(missed, 5), ", "))
		if len(findings) == 0 {
			return notChecked(tool, "%s", reason) // a pass would claim files nobody looked at
		}
		res := done(tool, findings, engine.CategorySecurity)
		res.Reason = reason
		return res
	}
	return done(tool, findings, engine.CategorySecurity)
}

// unscanned returns the targets (relative to root) that semgrep did not report as scanned or that
// it reported an error for.
func unscanned(stdout []byte, root string, targets []string) []string {
	var out struct {
		Errors []struct {
			Path string `json:"path"`
		} `json:"errors"`
		Paths struct {
			Scanned []string `json:"scanned"`
		} `json:"paths"`
	}
	_ = json.Unmarshal(stdout, &out) // already parsed once by parseSemgrep
	ok := map[string]bool{}
	for _, s := range out.Paths.Scanned {
		ok[relPath(root, s)] = true
	}
	for _, e := range out.Errors {
		if e.Path != "" {
			ok[relPath(root, e.Path)] = false
		}
	}
	var missed []string
	for _, t := range targets {
		if rel := relPath(root, t); !ok[rel] {
			missed = append(missed, rel)
		}
	}
	sort.Strings(missed)
	return missed
}

func firstN(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return append(s[:n:n], fmt.Sprintf("and %d more", len(s)-n))
}
