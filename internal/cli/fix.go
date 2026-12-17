package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/detect"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/fixproof"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

// Exit codes of `shipwise fix`: 0 only when the fix is in the tree, proven.
const (
	ExitNotKept       = 1 // declined, or verification failed and the tree was restored
	ExitRestoreFailed = 3 // needs the user: restore failed (run --recover) or a kept fix left its journal
)

// maxPatch bounds a patch file; a fix is small, and the whole patch is held in memory twice.
const maxPatch = 10 << 20

// journalDir is where fixproof keeps its crash journal; "" = the user cache dir. Tests override it.
var journalDir = ""

// Fix implements `shipwise fix`. stdin answers the confirmation prompt.
func Fix(ctx context.Context, args []string, scanners []engine.Scanner, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	patchFile := fs.String("patch", "", "unified diff to apply and prove")
	findingID := fs.String("finding", "", "finding ID (from shipwise scan --format json) the change must fix")
	yes := fs.Bool("yes", false, "apply without asking (verification still decides whether the fix stays)")
	allowDirty := fs.Bool("allow-dirty", false, "allow changing files that have uncommitted changes")
	quick := fs.Bool("quick", false, "run only tests related to the changed files; never the full suite")
	deep := fs.Bool("deep", false, "always run the full test suite")
	timeout := fs.Duration("timeout", fixproof.DefaultCommandTimeout, "time limit for each build or test command")
	scanTimeout := fs.Duration("scan-timeout", engine.DefaultTimeout, "time limit for each scanner")
	recoverFlag := fs.Bool("recover", false, "restore the files of a fix that was interrupted (crash or kill)")
	online := fs.Bool("online", false, "allow scanner and advisory downloads")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "shipwise fix: "+format+"\n", a...)
		return ExitUsage
	}
	switch {
	case fs.NArg() > 1:
		return usageErr("expected at most one path, got %d", fs.NArg())
	case *quick && *deep:
		return usageErr("--quick and --deep cannot be combined")
	case *timeout <= 0 || *scanTimeout <= 0:
		return usageErr("timeouts must be positive")
	}
	root := "."
	if fs.NArg() == 1 {
		root = fs.Arg(0)
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return usageErr("%q is not a readable directory", root)
	}

	if *recoverFlag {
		ok, err := fixproof.Recover(root, journalDir)
		switch {
		case err != nil:
			fmt.Fprintf(stderr, "shipwise fix: recovery failed: %v\n", err)
			return ExitRestoreFailed
		case ok:
			fmt.Fprintln(stdout, "Recovered: the files of the interrupted fix are restored exactly as they were.")
		default:
			fmt.Fprintln(stdout, "Nothing to recover.")
		}
		return ExitOK
	}
	if fixproof.Pending(root, journalDir) {
		return usageErr("a previous fix was interrupted before it finished; run `shipwise fix --recover` first")
	}
	if *patchFile == "" && *findingID == "" {
		return usageErr("nothing to do: pass --finding ID (automatic fix) and/or --patch file.diff")
	}
	var patch []byte
	var files []fixproof.FileDiff
	if *patchFile != "" {
		var err error
		if patch, err = readPatch(*patchFile); err != nil {
			return usageErr("%v", err)
		}
		if files, err = fixproof.ParsePatch(patch); err != nil {
			return usageErr("%v", err)
		}
	}

	ctx = engine.WithScanOptions(ctx, engine.ScanOptions{Offline: !*online})
	project := detect.Detect(root)
	fmt.Fprintln(stdout, "Scanning before the change…")
	before := engine.RunWithTimeout(ctx, project, scanners, *scanTimeout)
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "shipwise fix: interrupted before anything was changed")
		return ExitNotKept
	}
	card := engine.Score(before)
	if err := report.Terminal(stdout, project, before, card, report.Options{}); err != nil {
		return usageErr("writing findings: %v", err)
	}
	baseline := allFindings(before)
	var targets []string
	var target engine.Finding
	if *findingID != "" {
		i := slices.IndexFunc(baseline, func(f engine.Finding) bool { return f.ID == *findingID })
		if i < 0 {
			return usageErr("finding %s is not in the current scan of %s", *findingID, project.Root)
		}
		target, targets = baseline[i], []string{*findingID}
	}

	mode := fixproof.ModeDefault
	switch {
	case *quick:
		mode = fixproof.ModeQuick
	case *deep:
		mode = fixproof.ModeDeep
	}
	// One reader for every prompt: a fresh bufio.Reader per question could swallow the next answer.
	in := bufio.NewReader(stdin)
	verifyOpts := fixproof.Options{Scanners: scanners, Mode: mode, Timeout: *timeout, ScanTimeout: *scanTimeout, BaselineChecks: before}

	if patch == nil {
		return fixUpgrade(ctx, upgradeRun{
			root: root, project: project, finding: target, baseline: baseline, before: before,
			scanners: scanners, verify: verifyOpts, yes: *yes, allowDirty: *allowDirty, in: in,
		}, stdout, stderr)
	}

	fmt.Fprintf(stdout, "\nProposed change (%d files):\n\n", len(files))
	if _, err := stdout.Write(patch); err != nil {
		return usageErr("writing patch preview: %v", err)
	}
	if !*yes && !confirm(in, stdout, "\nRun this project’s build, tests and re-scan in a temporary copy, then apply this exact change if verified? [y/N] ") {
		fmt.Fprintln(stdout, "Not applied. Nothing was changed.")
		return ExitNotKept
	}

	verifyOpts.Targets = targets
	opts := fixproof.ProveOptions{
		Apply:  fixproof.ApplyOptions{AllowDirty: *allowDirty, JournalDir: journalDir},
		Verify: verifyOpts,
	}
	fmt.Fprintln(stdout, "\nVerifying in a temporary project copy…")
	proof, err := fixproof.Prove(ctx, project, patch, baseline, opts)
	// Checked first: Apply's own mid-write restore can fail too, and then Changed is empty.
	if errors.Is(err, fixproof.ErrRestoreFailed) {
		if len(proof.Changed) > 0 {
			printOutcome(stdout, proof)
		}
		fmt.Fprintf(stderr, "\nshipwise fix: %v\nYour files may still contain the change. Run `shipwise fix --recover` to restore them.\n", err)
		return ExitRestoreFailed
	}
	if err != nil && len(proof.Changed) == 0 {
		// Refused before anything was written.
		fmt.Fprintf(stderr, "shipwise fix: %v\n", err)
		if errors.Is(err, fixproof.ErrDirty) || errors.Is(err, fixproof.ErrPatch) || errors.Is(err, fixproof.ErrPending) {
			return ExitUsage
		}
		return ExitNotKept
	}
	printOutcome(stdout, proof)
	if errors.Is(err, fixproof.ErrJournalLeft) {
		// The proven fix is in the tree, but the next run would offer --recover, which undoes it.
		fmt.Fprintf(stderr, "\nshipwise fix: %v\n", err)
		return ExitRestoreFailed
	}
	if !proof.Kept {
		fmt.Fprintln(stdout, "\nFix not applied: verification did not pass.")
		return ExitNotKept
	}
	fmt.Fprintln(stdout, "\nFix kept: build, tests and re-scan passed.")
	fmt.Fprintln(stdout)
	writeFixReport(stdout, stderr, project, before, proof.Outcome.Scan.Results, proof.Outcome.Fixed, patch)
	return ExitOK
}

func writeFixReport(stdout, stderr io.Writer, project engine.Project, before, after []engine.Result, proven []engine.Finding, patch []byte) {
	fixes := make(map[string]report.Fix, len(proven))
	for _, f := range proven {
		fixes[f.ID] = report.Fix{Status: report.FixApplied, Diff: string(patch)}
	}
	first := report.Build(project, before, engine.Score(before), report.Options{Fixes: fixes})
	last := report.Build(project, after, engine.Score(after), report.Options{})
	if err := report.WriteCompareTerminal(stdout, report.Compare(first, last), report.Options{Color: wantColor(stdout)}); err != nil {
		fmt.Fprintf(stderr, "shipwise fix: writing report: %v\n", err)
	}
}

func readPatch(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("cannot read patch: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPatch+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read patch: %w", err)
	}
	if len(data) > maxPatch {
		return nil, fmt.Errorf("patch is larger than %d MB", maxPatch>>20)
	}
	return data, nil
}

func allFindings(results []engine.Result) []engine.Finding {
	var out []engine.Finding
	for _, r := range results {
		out = append(out, r.Findings...)
	}
	return out
}

// confirm reads one answer line; anything but y/yes (including EOF) is no.
func confirm(in *bufio.Reader, out io.Writer, question string) bool {
	fmt.Fprint(out, question)
	line, _ := in.ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

// printStep prints one build/test/install step; a failed step shows the end of its output.
func printStep(w io.Writer, s fixproof.Step) {
	line := fmt.Sprintf("  %-24s %-11s", s.Name, s.Status)
	if s.Selection != "" {
		line += " " + s.Selection
	}
	if s.Passed >= 0 {
		line += fmt.Sprintf(" — %d passed, %d failed", s.Passed, max(s.Failed, 0))
	}
	if s.Reason != "" {
		line += " (" + s.Reason + ")"
	}
	fmt.Fprintln(w, line)
	if s.Status == engine.StatusFail && s.Output != "" {
		for _, l := range lastLines(s.Output, 15) {
			fmt.Fprintln(w, "      │ "+l)
		}
	}
}

func printOutcome(w io.Writer, p fixproof.Proof) {
	o := p.Outcome
	fmt.Fprintf(w, "\nVerification (%s):\n", strings.Join(p.Changed, ", "))
	for _, s := range o.Builds {
		printStep(w, s)
	}
	for _, s := range o.Tests {
		printStep(w, s)
	}
	scan := fmt.Sprintf("  %-24s %-11s %d fixed, %d new, %d not re-checked", "re-scan", o.Scan.Status, len(o.Fixed), len(o.Introduced), len(o.Unverified))
	if o.Scan.Reason != "" {
		scan += " (" + o.Scan.Reason + ")"
	}
	fmt.Fprintln(w, scan)
	for _, f := range o.Introduced {
		fmt.Fprintf(w, "      new: [%s] %s  %s\n", f.Severity, f.Location, f.Title)
	}
	if !o.Proven {
		fmt.Fprintln(w, "\nNot proven:")
		for _, r := range o.Reasons {
			fmt.Fprintln(w, "  - "+r)
		}
	}
}

func lastLines(s string, n int) []string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}
