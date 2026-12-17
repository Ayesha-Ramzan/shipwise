package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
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
const maxPatchBytes = 64 << 10 // keep the entire reviewable patch in the approval form

// maxCommandTimeout caps the per-command timeout an agent may ask for.
const maxCommandTimeout = 30 * time.Minute

// VerifyFixArgs is the input of verify_fix.
type VerifyFixArgs struct {
	Path       string   `json:"path,omitempty" jsonschema:"project directory; relative paths resolve against the server's working directory; must lie inside it or a --root"`
	Patch      string   `json:"patch" jsonschema:"the change as a unified diff (git diff format), paths relative to the project root"`
	FindingIDs []string `json:"finding_ids,omitempty" jsonschema:"ids of findings (from scan) the change must fix; each must be gone, re-checked by its own tool"`
	Keep       bool     `json:"keep,omitempty" jsonschema:"false (default): verify in a temporary project copy. true: apply the approved patch to the project only after proof"`
	Mode       string   `json:"mode,omitempty" jsonschema:"tests to run: default (related tests, else the full suite), quick (related tests only), deep (full suite)"`
	Timeout    string   `json:"timeout,omitempty" jsonschema:"time limit per build or test command, e.g. 90s or 10m (default 10m, at most 30m)"`
}

// VerifyFixResult is the output of verify_fix.
type VerifyFixResult struct {
	Verdict  string         `json:"verdict" jsonschema:"one plain line: proven or not, and whether the files changed"`
	Proven   bool           `json:"proven" jsonschema:"build, tests and re-scan all passed; not_checked steps make this false"`
	Kept     bool           `json:"kept" jsonschema:"the change is in the user's files now"`
	Restored bool           `json:"restored" jsonschema:"Shipwise did not keep a patch in the original project"`
	Proof    fixproof.Proof `json:"proof"`
	Score    report.Score   `json:"score" jsonschema:"known checks passing, before the change and in the re-scan after it"`
}

const verifyFixDescription = "Show the user the scan findings, location, risk, and proposed diff before calling. " +
	"Shipwise requests explicit approval from the MCP client for this exact patch and operation. " +
	"After approval it runs the project build, tests and re-scan in a temporary copy. " +
	"With keep:true, Shipwise writes the approved patch to the project only after it is proven. " +
	"With keep:false, the proof runs only in the copy. not_checked is NOT a pass. If the client cannot display approval forms, use the interactive Shipwise CLI."

func (s *server) addVerifyFix(srv *sdk.Server) {
	yes := true
	sdk.AddTool(srv, &sdk.Tool{
		Name:        "verify_fix",
		Title:       "Verify a fix with approval",
		Description: verifyFixDescription,
		Annotations: &sdk.ToolAnnotations{
			Title: "Verify a fix with approval", ReadOnlyHint: false, DestructiveHint: &yes, IdempotentHint: false, OpenWorldHint: &yes,
		},
	}, s.verifyFix)
}

func (s *server) verifyFix(ctx context.Context, req *sdk.CallToolRequest, in VerifyFixArgs) (*sdk.CallToolResult, VerifyFixResult, error) {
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
		return nil, none, fmt.Errorf("patch is larger than %d KiB; use the interactive Shipwise CLI", maxPatchBytes>>10)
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
	s.mu.Lock()
	busy := s.verifying[root]
	s.mu.Unlock()
	if busy {
		return nil, none, errors.New("another verify_fix is running on this project")
	}
	var preview report.Report
	if req != nil && req.Params != nil && req.Params.RequestState == "" && len(req.Params.InputResponses) == 0 {
		preview, err = s.lastScan(ctx, req, root)
		if err != nil {
			return nil, none, err
		}
		for _, id := range in.FindingIDs {
			if len(MatchingFindings(preview, id, false)) == 0 {
				return nil, none, fmt.Errorf("finding %q is not in the current scan of %s; scan again before proposing a fix", id, root)
			}
		}
	}
	approval, err := s.approveFix(ctx, req, root, in, preview)
	if approval != nil || err != nil {
		return approval, none, err
	}
	// Git history belongs to the original repository and cannot change through a source patch.
	scanOpts := engine.ScanOptionsFrom(s.scanContext(ctx))
	scanOpts.History = false
	ctx = engine.WithScanOptions(ctx, scanOpts)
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
		Verify: fixproof.Options{Scanners: s.cfg.Scanners, Mode: mode, Timeout: timeout, ScanTimeout: s.cfg.Timeout, Targets: in.FindingIDs, BaselineChecks: before},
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
	// Project commands can print credentials. The MCP response carries the statuses only.
	for i := range res.Proof.Outcome.Builds {
		res.Proof.Outcome.Builds[i].Output = ""
	}
	for i := range res.Proof.Outcome.Tests {
		res.Proof.Outcome.Tests[i].Output = ""
	}
	res.Verdict = verdict(res, err)
	return nil, res, nil
}

type fixApproval struct {
	session *sdk.ServerSession
	digest  [sha256.Size]byte
	expires time.Time
}

func (s *server) approveFix(ctx context.Context, req *sdk.CallToolRequest, root string, in VerifyFixArgs, preview report.Report) (*sdk.CallToolResult, error) {
	if req == nil || req.Session == nil || req.Params == nil {
		return nil, errors.New("user approval is required; use the interactive Shipwise CLI")
	}
	init := req.Session.InitializeParams()
	if init == nil || init.Capabilities == nil || init.Capabilities.Elicitation == nil ||
		(init.Capabilities.Elicitation.URL != nil && init.Capabilities.Elicitation.Form == nil) {
		return nil, errors.New("this client cannot display an approval form; use the interactive Shipwise CLI")
	}
	// Bind the approval to the resolved root, exact patch, and every verification option.
	in.Path = root
	args, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(args)
	now := time.Now()

	s.mu.Lock()
	for key, pending := range s.approvals {
		if !now.Before(pending.expires) {
			delete(s.approvals, key)
		}
	}
	if req.Params.RequestState != "" || len(req.Params.InputResponses) != 0 {
		approved, ok := s.approvals[req.Params.RequestState]
		if ok && approved.session == req.Session {
			delete(s.approvals, req.Params.RequestState)
		}
		s.mu.Unlock()
		if !ok || approved.session != req.Session || approved.digest != digest {
			return nil, errors.New("approval expired or does not match this patch; request approval again")
		}
		response, ok := req.Params.InputResponses["approve"].(*sdk.ElicitResult)
		if !ok || response == nil || response.Action != "accept" || response.Content["approve"] != true {
			return nil, errors.New("user did not approve this patch")
		}
		return nil, ctx.Err()
	}
	if len(s.approvals) >= 128 {
		s.mu.Unlock()
		return nil, errors.New("too many pending fix approvals; try again after they expire")
	}
	nonce := rand.Text()
	if s.approvals == nil {
		s.approvals = map[string]fixApproval{}
	}
	s.approvals[nonce] = fixApproval{session: req.Session, digest: digest, expires: now.Add(10 * time.Minute)}
	s.mu.Unlock()

	action := "Verify in a temporary project copy"
	if in.Keep {
		action = "Verify in a temporary project copy and apply the patch to the project if verified"
	}
	var findings strings.Builder
	fmt.Fprintf(&findings, "Scan: %d findings, %d checks skipped.\n", len(preview.Findings), len(preview.NotChecked))
	for _, id := range in.FindingIDs {
		if matched := MatchingFindings(preview, id, false); len(matched) != 0 {
			f := matched[0]
			fmt.Fprintf(&findings, "%s %s — %s\nRisk: %s\nSuggested fix: %s\n", strings.ToUpper(f.Severity),
				f.Location, f.Title, f.Risk, f.Solution)
		}
	}
	form := &sdk.ElicitParams{
		Mode: "form",
		Message: fmt.Sprintf("%s?\nProject: %q\nPatch SHA-256: %x\n"+
			"Verification runs this project's build and test commands.\n\n%s\n%s",
			action, root, sha256.Sum256([]byte(in.Patch)), findings.String(), in.Patch),
		RequestedSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{"approve": map[string]any{
				"type": "boolean", "title": "Approve this patch and verification", "default": false,
			}},
			"required": []string{"approve"},
		},
	}
	return &sdk.CallToolResult{InputRequests: sdk.InputRequestMap{"approve": form}, RequestState: nonce}, nil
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
