package fixproof

import (
	"context"
	"os/exec"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// goRepo is a committed Go module with a passing test, for end-to-end Prove runs.
func goRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	return newRepo(t, map[string]string{
		"go.mod":            "module example.com/p\n\ngo 1.21\n",
		"calc/calc.go":      "package calc\n\n" + goodCalc,
		"calc/calc_test.go": "package calc\n\nimport \"testing\"\n\n" + goodTest,
	})
}

func calcPatch(body string) []byte {
	return []byte("--- a/calc/calc.go\n+++ b/calc/calc.go\n@@ -1,3 +1,3 @@\n package calc\n \n-" + goodCalc + "+" + body)
}

func TestProve(t *testing.T) {
	cases := []struct {
		name string
		body string
		kept bool
	}{
		{"proven change is kept", "func Add(a, b int) int { return b + a }\n", true},
		{"failing tests are reverted", "func Add(a, b int) int { return a * b }\n", false},
		{"build error is reverted", "func Add(a, b int) int { return a + }\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			root := goRepo(t)
			before := treeState(t, root)
			jdir := t.TempDir()
			opts := ProveOptions{Apply: ApplyOptions{JournalDir: jdir}, Verify: Options{Scanners: []engine.Scanner{scanStub{}}}}
			proof, err := Prove(context.Background(), engine.Project{Root: root}, calcPatch(c.body), nil, opts)
			if err != nil {
				t.Fatal(err)
			}
			if proof.Kept != c.kept {
				t.Fatalf("Kept = %v, want %v; reasons %q", proof.Kept, c.kept, proof.Outcome.Reasons)
			}
			if c.kept {
				if readFile(t, root, "calc/calc.go") != "package calc\n\n"+c.body {
					t.Fatal("kept change is not in the tree")
				}
			} else {
				assertSameTree(t, root, before)
			}
			if Pending(root, jdir) {
				t.Fatal("journal left behind")
			}
		})
	}
}

func TestProvePanicRestores(t *testing.T) {
	root := goRepo(t)
	before := treeState(t, root)
	jdir := t.TempDir()
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("panic was swallowed")
			}
		}()
		opts := ProveOptions{Apply: ApplyOptions{JournalDir: jdir}, Verify: Options{Scanners: []engine.Scanner{scanStub{}}}}
		// The engine runner already recovers scanner panics, so simulate a bug in fixproof itself.
		verifyHook = func() { panic("verify bug") }
		defer func() { verifyHook = nil }()
		Prove(context.Background(), engine.Project{Root: root}, calcPatch("func Add(a, b int) int { return b + a }\n"), nil, opts)
	}()
	assertSameTree(t, root, before)
	if Pending(root, jdir) {
		t.Fatal("journal left after panic restore")
	}
}

// Trial proves a change and then restores it exactly, even when proven (MCP verify_fix keep:false).
func TestProveTrialRestoresProvenChange(t *testing.T) {
	root := goRepo(t)
	before := treeState(t, root)
	jdir := t.TempDir()
	opts := ProveOptions{Apply: ApplyOptions{JournalDir: jdir}, Verify: Options{Scanners: []engine.Scanner{scanStub{}}}, Trial: true}
	proof, err := Prove(context.Background(), engine.Project{Root: root}, calcPatch("func Add(a, b int) int { return b + a }\n"), nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !proof.Outcome.Proven || proof.Kept {
		t.Fatalf("Proven = %v, Kept = %v; want proven and not kept (reasons %q)", proof.Outcome.Proven, proof.Kept, proof.Outcome.Reasons)
	}
	if len(proof.Changed) != 1 || proof.Changed[0] != "calc/calc.go" {
		t.Fatalf("Changed = %v", proof.Changed)
	}
	assertSameTree(t, root, before)
	if Pending(root, jdir) {
		t.Fatal("journal left after a trial")
	}
}
