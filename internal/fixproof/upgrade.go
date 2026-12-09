package fixproof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// ErrNoAutoFix: Shipwise knows no deterministic fix for this finding; the user (or their agent)
// has to write the change.
var ErrNoAutoFix = errors.New("no automatic fix")

// UpgradePlan is a dependency upgrade worked out from a finding's Remedy, before anything runs.
type UpgradePlan struct {
	Finding engine.Finding
	Remedy  engine.Remedy
	Dir     string // slash-separated, relative to the root; "" = root. Holds manifest + lockfile.
	Manager string // "npm"
	Section string // the package.json section that lists the package
	Spec    string // its current version spec, e.g. "4.17.15" or "^4.17.15"
}

var (
	// npm package names (with optional scope); anything else is refused before it reaches argv.
	reNpmName = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$`)
	// A published version: no spaces, ranges or flags.
	reVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z.+-]*$`)
)

// PlanUpgrade checks that f can be fixed by an upgrade Shipwise automates: an npm package listed
// directly in the package.json next to the lockfile the finding points at, with a plain version
// spec. It runs nothing and touches no file.
func PlanUpgrade(root string, f engine.Finding) (UpgradePlan, error) {
	no := func(format string, a ...any) (UpgradePlan, error) {
		return UpgradePlan{}, fmt.Errorf("%w: "+format, append([]any{ErrNoAutoFix}, a...)...)
	}
	if f.Remedy == nil || f.Remedy.Kind != engine.RemedyUpgrade {
		return no("Shipwise knows no automatic fix for %s", f.ID)
	}
	r := *f.Remedy
	if r.Ecosystem != "npm" {
		return no("upgrades for %s packages are not automated yet (npm only)", r.Ecosystem)
	}
	// Remedy values come from the vulnerability database: treat them as untrusted argv input.
	if !reNpmName.MatchString(r.Package) || !reVersion.MatchString(r.To) || !reVersion.MatchString(r.From) {
		return no("unexpected package name or version in the finding (%q %q → %q)", r.Package, r.From, r.To)
	}
	lock := f.Location.File
	switch path.Base(lock) {
	case "package-lock.json":
	case "pnpm-lock.yaml", "yarn.lock":
		return no("%s projects are not automated yet (npm only)", path.Base(lock))
	default:
		return no("the finding does not point at an npm lockfile (%s)", lock)
	}
	plan := UpgradePlan{Finding: f, Remedy: r, Manager: "npm", Dir: path.Dir(lock)}
	if plan.Dir == "." {
		plan.Dir = ""
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return UpgradePlan{}, err
	}
	if realRoot, err = filepath.Abs(realRoot); err != nil {
		return UpgradePlan{}, err
	}
	if _, err := safeTarget(realRoot, lock); err != nil || path.IsAbs(lock) {
		return no("lockfile path %s is outside the project", lock)
	}
	root = realRoot
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(plan.manifest())))
	if err != nil {
		return no("cannot read %s: %v", plan.manifest(), err)
	}
	var pkg map[string]json.RawMessage
	if err := json.Unmarshal(data, &pkg); err != nil {
		return no("%s is not valid JSON: %v", plan.manifest(), err)
	}
	for _, sec := range []string{"dependencies", "devDependencies", "optionalDependencies"} {
		var deps map[string]string
		if raw, ok := pkg[sec]; ok && json.Unmarshal(raw, &deps) == nil {
			if spec, ok := deps[r.Package]; ok {
				plan.Section, plan.Spec = sec, spec
				break
			}
		}
	}
	if plan.Section == "" {
		return no("%s is a transitive dependency (not in %s); upgrading it needs an override, which is not automated yet", r.Package, plan.manifest())
	}
	// Automated: the exact vulnerable version, or a ^/~ range over a plain version. Anything else
	// (git URLs, "*", "latest", file:, complex ranges) needs a human decision.
	exact := plan.Spec == r.From
	ranged := len(plan.Spec) > 1 && (plan.Spec[0] == '^' || plan.Spec[0] == '~') && reVersion.MatchString(plan.Spec[1:])
	if !exact && !ranged {
		return no("%s has the version spec %q in %s; only exact versions and ^/~ ranges are automated", r.Package, plan.Spec, plan.manifest())
	}
	return plan, nil
}

func (p UpgradePlan) manifest() string { return path.Join(p.Dir, "package.json") }
func (p UpgradePlan) lockfile() string { return path.Join(p.Dir, "package-lock.json") }

// Files are the only files an upgrade may change in the user's tree.
func (p UpgradePlan) Files() []string { return []string{p.manifest(), p.lockfile()} }

// Describe is the one-line proposal shown before asking.
func (p UpgradePlan) Describe() string {
	return fmt.Sprintf("Upgrade %s from %s to %s (%s in %s), the lowest version that fixes every known advisory.",
		p.Remedy.Package, p.Remedy.From, p.Remedy.To, p.Section, p.manifest())
}

// installArgv keeps the user's spec style (exact, ^ or ~) and section, and never runs install
// scripts (decision #22.2): only the registry is contacted, no package code runs during install.
func (p UpgradePlan) installArgv() []string {
	argv := []string{p.Manager, "install", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier"}
	switch {
	case strings.HasPrefix(p.Spec, "^"):
		argv = append(argv, "--save-prefix=^")
	case strings.HasPrefix(p.Spec, "~"):
		argv = append(argv, "--save-prefix=~")
	default:
		argv = append(argv, "--save-exact")
	}
	switch p.Section {
	case "devDependencies":
		argv = append(argv, "--save-dev")
	case "optionalDependencies":
		argv = append(argv, "--save-optional")
	default:
		argv = append(argv, "--save-prod")
	}
	return append(argv, p.Remedy.Package+"@"+p.Remedy.To)
}

// UpgradeProof is the result of ProveUpgrade. Patch is set only when the upgrade is proven.
type UpgradeProof struct {
	Install Step     `json:"install"`
	Changed []string `json:"changed"`
	Outcome Outcome  `json:"outcome"`
	Proven  bool     `json:"proven"`
	Patch   []byte   `json:"-"`
}

// ProveUpgrade performs the upgrade in a temporary copy of the project (decision #22.3), never
// in the user's tree: install there, then build, tests and re-scan, which must fix the finding.
// The caller must already have the user's consent for the network (the package registry). When
// proven, Patch holds the manifest + lockfile changes to apply to the real tree with Apply.
func ProveUpgrade(ctx context.Context, p engine.Project, plan UpgradePlan, baseline []engine.Finding, opts Options) (UpgradeProof, error) {
	var up UpgradeProof
	tmp, err := os.MkdirTemp("", "shipwise-fix-")
	if err != nil {
		return up, err
	}
	defer os.RemoveAll(tmp)
	if err := copyTree(p.Root, tmp); err != nil {
		return up, fmt.Errorf("copying the project: %w", err)
	}

	if opts.Timeout <= 0 {
		opts.Timeout = DefaultCommandTimeout
	}
	install := command{name: "install (" + plan.Manager + ")", argv: plan.installArgv()}
	up.Install = runStep(ctx, filepath.Join(tmp, filepath.FromSlash(plan.Dir)), opts.Timeout, install, nil)
	if up.Install.Status != engine.StatusPass {
		up.Outcome.Reasons = []string{fmt.Sprintf("%s %s: %s", install.name, up.Install.Status, up.Install.Reason)}
		return up, nil
	}

	for _, f := range plan.Files() {
		before, _ := os.ReadFile(filepath.Join(p.Root, filepath.FromSlash(f)))
		after, err := os.ReadFile(filepath.Join(tmp, filepath.FromSlash(f)))
		if err != nil {
			return up, fmt.Errorf("reading %s after install: %w", f, err)
		}
		if d := UnifiedDiff(f, before, after); d != nil {
			up.Changed = append(up.Changed, f)
			up.Patch = append(up.Patch, d...)
		}
	}
	if len(up.Changed) == 0 {
		up.Patch = nil
		up.Outcome.Reasons = []string{"the install changed neither the manifest nor the lockfile"}
		return up, nil
	}

	opts.Targets = append(opts.Targets, plan.Finding.ID)
	copyProject := p
	copyProject.Root = tmp
	up.Outcome = VerifyWith(ctx, copyProject, up.Changed, baseline, opts)
	up.Proven = up.Outcome.Proven
	if !up.Proven {
		up.Patch = nil
	}
	return up, nil
}

// copySkip are never copied: VCS data, installed dependencies (the copy installs its own) and
// virtualenvs, at any depth.
var copySkip = map[string]bool{".git": true, "node_modules": true, ".venv": true, "venv": true, "__pycache__": true}

// copyTree copies regular files (with their modes), directories and symlinks (as links).
// Sockets, devices and the like are skipped.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil || rel == "." {
			return err
		}
		if d.IsDir() && copySkip[d.Name()] {
			return filepath.SkipDir
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.Mkdir(target, info.Mode().Perm()|0o700)
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		case info.Mode().IsRegular():
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(target, data, info.Mode().Perm())
		}
		return nil
	})
}

// Dirty lists files with uncommitted changes (git status), for an early check before slow work.
func Dirty(ctx context.Context, root string, files []string) ([]string, error) {
	return gitDirty(ctx, root, files)
}
