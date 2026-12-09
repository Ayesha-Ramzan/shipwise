package mcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Ayesha-Ramzan/shipwise/internal/detect"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/fixproof"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

// maxPatchBytes bounds a patch, like `shipwise fix` does: a fix is small.
const maxPatchBytes = 10 << 20

// maxCommandTimeout caps the per-command timeout an agent may ask for.
const maxCommandTimeout = 30 * time.Minute

// VerifyFixArgs is the input of verify_fix.
type VerifyFixArgs struct {
	Path       string   `json:"path,omitempty" jsonschema:"project directory; relative paths resolve against the server's working directory; must lie inside it or a --root"`
	Patch      string   `json:"patch" jsonschema:"the change as a unified diff (git diff format), paths relative to the project root"`
	FindingIDs []string `json:"finding_ids,omitempty" jsonschema:"ids of findings (from scan) the change must fix; each must be gone, re-checked by its own tool"`
	Keep       bool     `json:"keep,omitempty" jsonschema:"false (default): always restore the files after verifying. true: keep the change only if it is proven. Use true only when the user asked for it"`
	Mode       string   `json:"mode,omitempty" jsonschema:"tests to run: default (related tests, else the full suite), quick (related tests only), deep (full suite)"`
	Timeout    string   `json:"timeout,omitempty" jsonschema:"time limit per build or test command, e.g. 90s or 10m (default 10m, at most 30m)"`
}

// VerifyFixResult is the output of verify_fix.
type VerifyFixResult struct {
	Verdict  string         `json:"verdict" jsonschema:"one plain line: proven or not, and whether the files changed"`
	Proven   bool           `json:"proven" jsonschema:"build, tests and re-scan all passed; not_checked steps make this false"`
	Kept     bool           `json:"kept" jsonschema:"the change is in the user's files now"`
	Restored bool           `json:"restored" jsonschema:"the user's files are byte-identical to before the call"`
	Proof    fixproof.Proof `json:"proof"`
	Score    report.Score   `json:"score" jsonschema:"known checks passing, before the change and in the re-scan after it"`
}

const verifyFixDescription = "Prove a code change before it is kept. Shipwise TEMPORARILY WRITES the patch into the user's files, " +
	"runs the project's build and tests and a re-scan, and then RESTORES the files byte-for-byte (keep:false, the default). " +
	"With keep:true the change stays only if it is proven; otherwise it is restored. " +
	"Refused without writing anything when a target file has uncommitted changes, the project is not a git repository, " +
	"or an earlier fix was interrupted (then the user runs `shipwise fix --recover`). " +
	"Returns proven, kept, restored, a one-line verdict, every build/test step with its status and output tail, " +
	"fixed/new/not re-checked findings, and the score before → after. " +
	"not_checked is NOT a pass: a project without tests is never proven. " +
	"Ask the user before calling this tool, and before calling it with keep:true."

func (s *server) addVerifyFix(srv *sdk.Server) {
	yes, no := true, false
	sdk.AddTool(srv, &sdk.Tool{
		Name:        "verify_fix",
		Title:       "Verify a fix (applies it temporarily)",
		Description: verifyFixDescription,
		Annotations: &sdk.ToolAnnotations{
			Title: "Verify a fix (applies it temporarily)", ReadOnlyHint: false, DestructiveHint: &yes, IdempotentHint: false, OpenWorldHint: &no,
		},
	}, s.verifyFix)
}

func (s *server) verifyFix(ctx context.Context, _ *sdk.CallToolRequest, in VerifyFixArgs) (*sdk.CallToolResult, VerifyFixResult, error) {
	var none VerifyFixResult
	root, err := s.cfg.Roots.Resolve(in.Path)
	if err != nil {
		return nil, none, err
	}
	patch := []byte(in.Patch)
	switch {
	case strings.TrimSpace(in.Patch) == "":
		return nil, none, errors.New("patch is required: pass the change as a unified diff")
	case len(patch) > maxPatchBytes:
		return nil, none, fmt.Errorf("patch is larger than %d MB", maxPatchBytes>>20)
	}
	if _, err := fixproof.ParsePatch(patch); err != nil {
		return nil, none, fmt.Errorf("patch refused, nothing was written: %w", err)
	}
	mode, err := parseMode(in.Mode)
	if err != nil {
		return nil, none, err
	}
	timeout, err := parseTimeout(in.Timeout)
	if err != nil {
		return nil, none, err
	}
	// One verify_fix per project at a time: a second one would see the first one's journal as an
	// "interrupted fix" and its baseline scan would read the patched tree.
	if err := s.verifyStart(root); err != nil {
		return nil, none, err
	}
	defer s.verifyEnd(root)

	// Checked inside the guard, so the journal is not this server's own. It may belong to a
	// `shipwise fix` running in a terminal right now: --recover then would undo that fix.
	if fixproof.Pending(root, s.cfg.JournalDir) {
		return nil, none, fmt.Errorf("nothing was written: %s", pendingAdvice(root))
	}

	// Baseline: a fresh scan, so "fixed" and "new" compare against the tree as it is right now.
	project := detect.Detect(root)
	before := engine.RunWithTimeout(ctx, project, s.cfg.Scanners, s.cfg.Timeout)
	if err := ctx.Err(); err != nil {
		return nil, none, fmt.Errorf("cancelled before anything was written: %w", err)
	}
	beforeCard := engine.Score(before)
	var baseline []engine.Finding
	for _, r := range before {
		baseline = append(baseline, r.Findings...)
	}
	for _, id := range in.FindingIDs {
		if !slices.ContainsFunc(baseline, func(f engine.Finding) bool { return f.ID == id }) {
			return nil, none, fmt.Errorf("finding %q is not in the current scan of %s; nothing was written", id, root)
		}
	}

	opts := fixproof.ProveOptions{
		// AllowDirty stays false: over MCP a fix is never mixed into the user's uncommitted work.
		Apply:  fixproof.ApplyOptions{JournalDir: s.cfg.JournalDir},
		Verify: fixproof.Options{Scanners: s.cfg.Scanners, Mode: mode, Timeout: timeout, ScanTimeout: s.cfg.Timeout, Targets: in.FindingIDs},
		Trial:  !in.Keep,
	}
	proof, err := fixproof.Prove(ctx, project, patch, baseline, opts)

	// Checked first: Apply's own mid-write restore can fail with an empty Changed.
	if errors.Is(err, fixproof.ErrRestoreFailed) {
		return nil, none, fmt.Errorf("%v. The user's files may still contain the change: ask the user to run `shipwise fix --recover` in %s", err, root)
	}
	if err != nil && len(proof.Changed) == 0 {
		return nil, none, refused(err)
	}

	after := proof.Outcome.Scan.Results
	res := VerifyFixResult{
		Proven:   proof.Outcome.Proven,
		Kept:     proof.Kept,
		Restored: !proof.Kept,
		Proof:    proof,
		Score:    report.Build(project, after, engine.Score(after), report.Options{Before: &beforeCard}).Score,
	}
	// The re-scan's full results are summarized by Score and the fixed/new lists; sending them
	// again would only fill the agent's context.
	res.Proof.Outcome.Scan.Results = []engine.Result{}
	res.Verdict = verdict(res, err)
	return nil, res, nil
}

func (s *server) verifyStart(root string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.verifying[root] {
		return errors.New("another verify_fix is running on this project; nothing was written. Wait for it to finish, then call again")
	}
	s.verifying[root] = true
	s.gen[root]++
	return nil
}

// verifyEnd also drops the cached scan: a kept fix (or a failed restore) changed the tree.
func (s *server) verifyEnd(root string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.verifying, root)
	delete(s.cache, root)
	s.gen[root]++
}

// refused explains an error from before anything was written.
func refused(err error) error {
	switch {
	case errors.Is(err, fixproof.ErrDirty):
		// fixproof's text offers --allow-dirty, which verify_fix deliberately does not have.
		detail, _, _ := strings.Cut(err.Error(), "; commit")
		return fmt.Errorf("refused, nothing was written: %s. verify_fix only changes files that are committed in git; "+
			"ask the user to commit or stash their changes first", detail)
	case errors.Is(err, fixproof.ErrPending):
		return fmt.Errorf("refused, nothing was written: %s", pendingAdvice(""))
	}
	return fmt.Errorf("refused, nothing was written: %w", err)
}

func verdict(r VerifyFixResult, err error) string {
	switch {
	case r.Kept && err != nil: // ErrJournalLeft
		return "proven and kept, but " + err.Error() + "; tell the user before they run `shipwise fix --recover`, which would undo the fix"
	case r.Kept:
		return "proven and kept: build, tests and re-scan passed, and the change is now in the user's files"
	case r.Proven:
		return "proven: build, tests and re-scan passed; the user's files are unchanged (keep was false). " +
			"Show the user the proof and the diff; apply the change only after they agree"
	}
	reason := "verification did not pass"
	if len(r.Proof.Outcome.Reasons) > 0 {
		reason = strings.Join(r.Proof.Outcome.Reasons, "; ")
	}
	return "not proven: " + reason + "; the user's files are unchanged"
}

func pendingAdvice(root string) string {
	where := "this project"
	if root != "" {
		where = root
	}
	return "another fix of " + where + " is in progress (`shipwise fix` running in a terminal) or was interrupted. " +
		"Ask the user: if no `shipwise fix` is running, they run `shipwise fix --recover` in that directory to restore the files first"
}

func parseMode(m string) (fixproof.Mode, error) {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "", "default":
		return fixproof.ModeDefault, nil
	case "quick":
		return fixproof.ModeQuick, nil
	case "deep":
		return fixproof.ModeDeep, nil
	}
	return 0, fmt.Errorf("unknown mode %q; use default, quick or deep", m)
}

func parseTimeout(t string) (time.Duration, error) {
	if strings.TrimSpace(t) == "" {
		return fixproof.DefaultCommandTimeout, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(t))
	if err != nil || d <= 0 || d > maxCommandTimeout {
		return 0, fmt.Errorf("timeout %q must be a duration like 90s or 10m, at most %s", t, maxCommandTimeout)
	}
	return d, nil
}
