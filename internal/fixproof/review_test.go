package fixproof

// Regression tests for the self-review findings on #21, one per finding.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// #1: jest/vitest with --passWithNoTests exit 0 without a "Tests:" line; that is not a pass.
func TestNodeNoTestsIsNotChecked(t *testing.T) {
	for _, out := range []string{"No tests found, exiting with code 0\n", "No test files found, exiting with code 0\n"} {
		if got := nodeNoTests(0, out); got != reasonNoTests {
			t.Errorf("nodeNoTests(%q) = %q, want %q", out, got, reasonNoTests)
		}
	}
	if nodeNoTests(0, "Tests: 3 passed, 3 total\n") != "" {
		t.Error("a real run must not be flagged")
	}
}

// #2: a build that did not finish (timeout, missing toolchain) must block the fix.
func TestJudgeBuildNotCheckedBlocks(t *testing.T) {
	o := Outcome{
		Builds: []Step{{Name: "build (npm)", Status: engine.StatusNotChecked, Reason: "timed out after 1m"}},
		Tests:  []Step{{Name: "tests (jest)", Status: engine.StatusPass}},
		Scan:   ScanCheck{Status: engine.StatusPass},
	}
	judge(&o, context.Background(), nil, nil)
	if o.Proven {
		t.Fatal("an unfinished build must not be proven")
	}
}

// #4: a restore that fails inside Apply must be reported as ErrRestoreFailed, not as "refused".
func TestApplyRestoreFailureIsReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	root := newRepo(t, baseFiles)
	jdir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t.Cleanup(func() { os.Chmod(root, 0o755) })
	opts := ApplyOptions{JournalDir: jdir, afterWrite: func(i int) {
		if i == 0 {
			os.Chmod(root, 0o555) // app.js can no longer be rewritten
			cancel()
		}
	}}
	_, err := Apply(ctx, root, []byte(multiPatch), opts)
	if !errors.Is(err, ErrRestoreFailed) || !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want ErrRestoreFailed wrapping the cancel", err)
	}
	if !Pending(root, jdir) {
		t.Fatal("journal must be kept when the restore failed")
	}
	os.Chmod(root, 0o755)
	if ok, err := Recover(root, jdir); !ok || err != nil {
		t.Fatalf("Recover = %v, %v", ok, err)
	}
	if readFile(t, root, "app.js") != baseFiles["app.js"] {
		t.Fatal("Recover did not restore app.js")
	}
}

// A failed proof leaves the original tree alone even when it cannot be written.
func TestFailedProofDoesNotNeedWritableProject(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	root := goRepo(t)
	calcDir := filepath.Join(root, "calc")
	t.Cleanup(func() { os.Chmod(calcDir, 0o755) })
	verifyHook = func() { os.Chmod(calcDir, 0o555) }
	defer func() { verifyHook = nil }()
	opts := ProveOptions{Apply: ApplyOptions{JournalDir: t.TempDir()}, Verify: Options{Scanners: []engine.Scanner{scanStub{}}}}
	proof, err := Prove(context.Background(), engine.Project{Root: root}, calcPatch("func Add(a, b int) int { return a * b }\n"), nil, opts)
	if err != nil || proof.Kept || proof.Outcome.Proven || len(proof.Changed) == 0 {
		t.Fatalf("Prove = %+v, %v; want failed proof with no write error", proof, err)
	}
}

// A successful proof must still refuse to write if the original journal cannot be created.
func TestProvenPatchRequiresWritableJournal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	root := goRepo(t)
	jdir := t.TempDir()
	t.Cleanup(func() { os.Chmod(jdir, 0o755) })
	verifyHook = func() { os.Chmod(jdir, 0o555) }
	defer func() { verifyHook = nil }()
	opts := ProveOptions{Apply: ApplyOptions{JournalDir: jdir}, Verify: Options{Scanners: []engine.Scanner{scanStub{}}}}
	proof, err := Prove(context.Background(), engine.Project{Root: root}, calcPatch("func Add(a, b int) int { return b + a }\n"), nil, opts)
	if err == nil || proof.Kept || proof.Outcome.Proven {
		t.Fatalf("Prove = %+v, %v; want journal creation failure with no kept patch", proof, err)
	}
}

// #6: a crash inside writeAtomic leaves its temp file; Recover removes it, so the tree is exact.
func TestRecoverRemovesCrashTempFile(t *testing.T) {
	root := newRepo(t, baseFiles)
	before := treeState(t, root)
	jdir := t.TempDir()
	if _, err := Apply(context.Background(), root, []byte(multiPatch), ApplyOptions{JournalDir: jdir}); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, root, map[string]string{".app.js.shipwise-tmp": "half"}) // killed mid-write
	if ok, err := Recover(root, jdir); !ok || err != nil {
		t.Fatalf("Recover = %v, %v", ok, err)
	}
	assertSameTree(t, root, before)
}

// #6: the temp name must be free before Apply starts, so a later one is provably ours.
func TestApplyRefusesWhenTempNameTaken(t *testing.T) {
	root := newRepo(t, baseFiles)
	writeFiles(t, root, map[string]string{".app.js.shipwise-tmp": "user file"})
	_, err := Apply(context.Background(), root, []byte(multiPatch), ApplyOptions{JournalDir: t.TempDir(), AllowDirty: true})
	if !errors.Is(err, ErrPatch) {
		t.Fatalf("err = %v, want ErrPatch", err)
	}
	if readFile(t, root, ".app.js.shipwise-tmp") != "user file" {
		t.Fatal("user's file was touched")
	}
}

// #7: a tampered journal must not steer Recover outside the project.
func TestRecoverRejectsUnsafeJournalPaths(t *testing.T) {
	for _, bad := range []string{"../outside.txt", "/etc/evil"} {
		t.Run(bad, func(t *testing.T) {
			parent := t.TempDir()
			root := filepath.Join(parent, "proj")
			os.Mkdir(root, 0o755)
			jdir := t.TempDir()
			jpath, _ := journalPath(jdir, root)
			j := journal{Root: root, Files: []snapshot{{Path: bad, Existed: true, Mode: 0o644, Data: []byte("pwned")}}}
			data, _ := json.Marshal(j)
			os.WriteFile(jpath, data, 0o600)
			if ok, err := Recover(root, jdir); err == nil {
				t.Fatalf("Recover = %v, nil; want an unsafe-path error", ok)
			}
			if _, err := os.Stat(filepath.Join(parent, "outside.txt")); err == nil {
				t.Fatal("wrote outside the project")
			}
		})
	}
}
