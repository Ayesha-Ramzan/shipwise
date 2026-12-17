package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/fixproof"
)

// upgradeRun carries what `shipwise fix --finding ID` (without --patch) needs.
type upgradeRun struct {
	root       string
	project    engine.Project
	finding    engine.Finding
	baseline   []engine.Finding
	before     []engine.Result
	scanners   []engine.Scanner
	verify     fixproof.Options
	yes        bool
	allowDirty bool
	in         *bufio.Reader
}

// maxShownDiffLines keeps a regenerated lockfile from flooding the terminal; the full diff is
// written to a file and its path printed, so nothing the user approves is hidden.
const maxShownDiffLines = 80

// fixUpgrade is the automatic fix for an OSV finding with an upgrade Remedy (decisions
// #22.2/.3): network consent, prove the upgrade in a temporary copy, show the diff, ask, then
// write only manifest + lockfile to the user's tree.
func fixUpgrade(ctx context.Context, r upgradeRun, stdout, stderr io.Writer) int {
	plan, err := fixproof.PlanUpgrade(r.root, r.finding)
	if err != nil {
		fmt.Fprintf(stderr, "shipwise fix: %v\nWrite the change yourself (or with your agent) and pass it with --patch.\n", err)
		return ExitUsage
	}
	// Fail fast: the proof below downloads packages and runs the test suite.
	if !r.allowDirty {
		dirty, err := fixproof.Dirty(ctx, r.project.Root, plan.Files())
		switch {
		case err != nil:
			fmt.Fprintf(stderr, "shipwise fix: cannot tell whether %s are committed (%v); commit first or use --allow-dirty\n", strings.Join(plan.Files(), ", "), err)
			return ExitUsage
		case len(dirty) > 0:
			fmt.Fprintf(stderr, "shipwise fix: %s have uncommitted changes; commit or stash them first, or use --allow-dirty\n", strings.Join(dirty, ", "))
			return ExitUsage
		}
	}

	fmt.Fprintf(stdout, "\nProposed fix for %s:\n  %s\n", r.finding.ID, plan.Describe())
	consent := fmt.Sprintf("\nThis runs %s to download %s@%s (and the project's other dependencies) from the package registry\n"+
		"your project uses. Package names and versions are sent; your code is not. Install scripts are not run.\n"+
		"The upgrade is verified in a temporary copy; your project is not changed until you approve the result.\n"+
		"Continue? [y/N] ", plan.Manager, plan.Remedy.Package, plan.Remedy.To)
	if !r.yes && !confirm(r.in, stdout, consent) {
		fmt.Fprintln(stdout, "Not done. Nothing was downloaded or changed.")
		return ExitNotKept
	}

	fmt.Fprintln(stdout, "\nUpgrading in a temporary copy and verifying…")
	up, err := fixproof.ProveUpgrade(ctx, r.project, plan, r.baseline, r.verify)
	if err != nil {
		fmt.Fprintf(stderr, "shipwise fix: %v\nNothing was written to your project.\n", err)
		return ExitNotKept
	}
	fmt.Fprintln(stdout)
	printStep(stdout, up.Install)
	if up.Install.Status == engine.StatusPass && len(up.Changed) > 0 {
		printOutcome(stdout, fixproof.Proof{Changed: up.Changed, Outcome: up.Outcome})
	}
	if !up.Proven {
		if up.Install.Status != engine.StatusPass || len(up.Changed) == 0 {
			fmt.Fprintln(stdout, "\nNot proven:")
			for _, reason := range up.Outcome.Reasons {
				fmt.Fprintln(stdout, "  - "+reason)
			}
		}
		fmt.Fprintln(stdout, "\nUpgrade not proven: nothing was written to your project.")
		return ExitNotKept
	}

	fmt.Fprintf(stdout, "\nVerified change to write (%s):\n\n", strings.Join(up.Changed, ", "))
	if err := showPatch(stdout, up.Patch); err != nil {
		fmt.Fprintf(stderr, "shipwise fix: cannot preview full upgrade: %v\n", err)
		return ExitNotKept
	}
	if !r.yes && !confirm(r.in, stdout, fmt.Sprintf("\nWrite these changes to %s? [y/N] ", strings.Join(up.Changed, ", "))) {
		fmt.Fprintln(stdout, "Not written. Nothing was changed in your project.")
		return ExitNotKept
	}

	u, err := up.Apply(ctx, r.root, fixproof.ApplyOptions{AllowDirty: r.allowDirty, JournalDir: journalDir})
	switch {
	case errors.Is(err, fixproof.ErrRestoreFailed):
		fmt.Fprintf(stderr, "\nshipwise fix: %v\nYour files may still contain the change. Run `shipwise fix --recover` to restore them.\n", err)
		return ExitRestoreFailed
	case err != nil:
		fmt.Fprintf(stderr, "shipwise fix: could not write the change: %v\nNothing was changed in your project.\n", err)
		if errors.Is(err, fixproof.ErrDirty) || errors.Is(err, fixproof.ErrPatch) || errors.Is(err, fixproof.ErrPending) {
			return ExitUsage
		}
		return ExitNotKept
	}
	if err := u.Commit(); err != nil {
		fmt.Fprintf(stderr, "\nshipwise fix: %v\n", err)
		return ExitRestoreFailed
	}

	fmt.Fprintln(stdout, "\nFix kept: the same change passed install, build, tests and re-scan in a temporary copy.")
	// The report rescans the real tree, so it shows the user's project, not the copy.
	after := engine.RunWithTimeout(ctx, r.project, r.scanners, r.verify.ScanTimeout)
	fmt.Fprintln(stdout)
	writeFixReport(stdout, stderr, r.project, r.before, after, up.Outcome.Fixed, up.Patch)
	dir := path.Join(".", plan.Dir)
	fmt.Fprintf(stdout, "\nNext step (manual): run `%s install` in %s so node_modules matches the new lockfile.\n"+
		"Shipwise does not touch node_modules.\n", plan.Manager, dir)
	return ExitOK
}

// showPatch prints a diff, cutting long ones short. The full diff then goes to a temp file whose
// path is printed, so the user can read everything they are asked to approve.
func showPatch(w io.Writer, patch []byte) error {
	lines := strings.SplitAfter(string(patch), "\n")
	if len(lines) <= maxShownDiffLines {
		_, err := w.Write(patch)
		return err
	}
	f, err := os.CreateTemp("", "shipwise-fix-*.diff")
	if err != nil {
		return err
	}
	_, err = f.Write(patch)
	if err := errors.Join(err, f.Close()); err != nil {
		os.Remove(f.Name())
		return err
	}
	for _, line := range lines[:maxShownDiffLines] {
		if _, err := io.WriteString(w, line); err != nil {
			os.Remove(f.Name())
			return err
		}
	}
	_, err = fmt.Fprintf(w, "… %d more lines. Full diff: %s\n", len(lines)-maxShownDiffLines, f.Name())
	return err
}
