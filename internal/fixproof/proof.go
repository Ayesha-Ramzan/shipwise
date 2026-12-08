package fixproof

import (
	"context"
	"fmt"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// verifyHook lets tests simulate a crash between Apply and Verify.
var verifyHook func()

// ProveOptions combine Apply and Verify options.
type ProveOptions struct {
	Apply  ApplyOptions
	Verify Options
}

// Proof is the result of Prove.
type Proof struct {
	Changed []string `json:"changed"` // slash-separated, relative to the root
	Outcome Outcome  `json:"outcome"`
	Kept    bool     `json:"kept"`
}

// Prove is the fix-proof loop that `shipwise fix` and the MCP verify_fix tool share: apply the
// patch, verify it, and keep it only if the outcome is proven; otherwise restore every file
// exactly. The caller must already have the user's approval to try the patch.
//
// An error before anything was written (patch refused, dirty tree, pending journal) returns a
// zero Proof. An error after writing means the restore itself failed: the journal is kept and
// `shipwise fix --recover` (Recover) can retry; the error says so.
func Prove(ctx context.Context, p engine.Project, patch []byte, baseline []engine.Finding, opts ProveOptions) (proof Proof, err error) {
	u, err := Apply(ctx, p.Root, patch, opts.Apply)
	if err != nil {
		return Proof{}, err
	}
	proof.Changed = u.Files()
	// A panic in verification (a scanner bug, say) must not leave the patch in place.
	defer func() {
		if r := recover(); r != nil {
			_ = u.Restore()
			panic(r)
		}
	}()

	if verifyHook != nil {
		verifyHook()
	}
	proof.Outcome = VerifyWith(ctx, p, proof.Changed, baseline, opts.Verify)
	if proof.Outcome.Proven {
		proof.Kept = true
		if err := u.Commit(); err != nil {
			// The change is proven and stays; only the journal could not be removed. Leaving it
			// would make --recover undo a good fix, so this must be loud.
			return proof, fmt.Errorf("fix kept, but its undo journal could not be removed: %w", err)
		}
		return proof, nil
	}
	if err := u.Restore(); err != nil {
		return proof, fmt.Errorf("verification failed and restoring the original files ALSO failed: %w; run shipwise fix --recover", err)
	}
	return proof, nil
}
