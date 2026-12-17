package fixproof

import (
	"context"
	"fmt"
	"os"

	"github.com/Ayesha-Ramzan/shipwise/internal/detect"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// verifyHook lets tests simulate a failure during verification.
var verifyHook func()

// ProveOptions combine Apply and Verify options.
type ProveOptions struct {
	Apply  ApplyOptions
	Verify Options
	Trial  bool // verify the patch in the copy without writing it to the project
}

// Proof is the result of Prove.
type Proof struct {
	Changed []string `json:"changed"`
	Outcome Outcome  `json:"outcome"`
	Kept    bool     `json:"kept"`
}

// Prove applies the approved patch in a temporary project copy and verifies it there.
// Only the original patch is eligible to be written to the user's project.
func Prove(ctx context.Context, p engine.Project, patch []byte, baseline []engine.Finding, opts ProveOptions) (Proof, error) {
	files, err := ParsePatch(patch)
	if err != nil {
		return Proof{}, err
	}
	if Pending(p.Root, opts.Apply.JournalDir) {
		return Proof{}, ErrPending
	}
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path
	}
	if !opts.Apply.AllowDirty {
		dirty, err := gitDirty(ctx, p.Root, paths)
		if err != nil {
			return Proof{}, fmt.Errorf("%w: cannot tell whether the files are committed (%v)", ErrDirty, err)
		}
		if len(dirty) != 0 {
			return Proof{}, fmt.Errorf("%w: %v", ErrDirty, dirty)
		}
	}
	tmp, err := os.MkdirTemp("", "shipwise-proof-*")
	if err != nil {
		return Proof{}, err
	}
	defer os.RemoveAll(tmp)
	copyDir, err := os.MkdirTemp(tmp, "project-*")
	if err != nil {
		return Proof{}, err
	}
	if err := copyTree(ctx, p.Root, copyDir, true); err != nil {
		return Proof{}, fmt.Errorf("copying the project: %w", err)
	}
	u, err := Apply(ctx, copyDir, patch, ApplyOptions{AllowDirty: true, JournalDir: tmp})
	if err != nil {
		return Proof{}, err
	}
	if err := u.Commit(); err != nil {
		return Proof{}, fmt.Errorf("preparing verification copy: %v", err)
	}
	work, err := os.OpenRoot(copyDir)
	if err != nil {
		return Proof{}, err
	}
	defer work.Close()
	patched := make([]snapshot, len(paths))
	for i, path := range paths {
		patched[i], err = readSnapshot(work, path)
		if err != nil {
			return Proof{}, err
		}
	}
	if verifyHook != nil {
		verifyHook()
	}
	opts.Verify.lineMaps = make(map[string][]lineShift, len(paths))
	for i, path := range paths {
		opts.Verify.lineMaps[path] = mapEditedLines(u.j.Files[i].Data, patched[i].Data)
	}
	proof := Proof{Changed: paths, Outcome: VerifyWith(ctx, detect.DetectContext(ctx, copyDir), paths, baseline, opts.Verify)}
	for i, path := range paths {
		after, err := readSnapshot(work, path)
		if err != nil || !sameSnapshot(after, patched[i]) {
			proof.Outcome.Proven = false
			proof.Outcome.Reasons = append(proof.Outcome.Reasons, fmt.Sprintf("verification changed the approved file %s", path))
		}
	}
	if !proof.Outcome.Proven || opts.Trial {
		return proof, nil
	}
	opts.Apply.expected = u.j.Files
	kept, err := Apply(ctx, p.Root, patch, opts.Apply)
	if err != nil {
		proof.Outcome.Proven = false
		proof.Outcome.Reasons = append(proof.Outcome.Reasons, err.Error())
		return proof, err
	}
	proof.Kept = true
	return proof, kept.Commit()
}
