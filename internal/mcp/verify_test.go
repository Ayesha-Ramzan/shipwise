package mcp

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/fixproof"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

const (
	calcSrc  = "package calc\n\n// insecure\nfunc Add(a, b int) int { return a + b }\n"
	calcTest = "package calc\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatal(\"Add\")\n\t}\n}\n"
	markerID = "marker:calc/calc.go:3"
)

// calcPatch replaces lines 3-4 of calcSrc (the comment and the function) with comment and fn.
func calcPatch(comment, fn string) string {
	return "--- a/calc/calc.go\n+++ b/calc/calc.go\n@@ -1,4 +1,4 @@\n package calc\n \n" +
		"-// insecure\n-func Add(a, b int) int { return a + b }\n" +
		"+" + comment + "\n+" + fn + "\n"
}

var (
	goodPatch  = calcPatch("// checked", "func Add(a, b int) int { return a + b }")
	failPatch  = calcPatch("// checked", "func Add(a, b int) int { return a * b }")
	buildPatch = calcPatch("// checked", "func Add(a, b int) int { return a + }")
	// keeps the marker: tests pass, but the finding is not fixed.
	unfixPatch = calcPatch("// insecure", "func Add(a, b int) int { return b + a }")
)

// marker reports a finding wherever calc/calc.go still says "insecure". With block set, its second
// run (the re-scan) waits for ctx, so a test can cancel mid-verification.
type marker struct {
	block   bool
	runs    int
	blocked chan struct{}
}

func (m *marker) Name() string                { return "marker" }
func (m *marker) Applies(engine.Project) bool { return true }
func (m *marker) Scan(ctx context.Context, p engine.Project) engine.Result {
	m.runs++
	if m.block && m.runs > 1 {
		close(m.blocked)
		<-ctx.Done()
		return engine.Result{Tool: "marker", Status: engine.StatusNotChecked, Reason: "cancelled"}
	}
	res := engine.Result{Tool: "marker", Status: engine.StatusPass, Categories: []engine.Category{engine.CategorySecurity}}
	b, err := os.ReadFile(filepath.Join(p.Root, "calc", "calc.go"))
	if err != nil {
		return engine.Result{Tool: "marker", Status: engine.StatusNotChecked, Reason: err.Error()}
	}
	if strings.Contains(string(b), "insecure") {
		res.Status = engine.StatusFail
		res.Findings = []engine.Finding{{
			ID: markerID, Tool: "marker", RuleID: "insecure", Title: "insecure marker", Severity: engine.SeverityHigh,
			Category: engine.CategorySecurity, Location: engine.Location{File: "calc/calc.go", Line: 3},
		}}
	}
	return res
}

// gitRepo commits files into a new repository.
func gitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, p, body)
	}
	gitRun(t, dir, "init", "-q")
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "init")
	return dir
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func goRepo(t *testing.T, withTests bool) string {
	files := map[string]string{"go.mod": "module example.com/p\n\ngo 1.21\n", "calc/calc.go": calcSrc}
	if withTests {
		files["calc/calc_test.go"] = calcTest
	}
	return gitRepo(t, files)
}

type fileState struct {
	data  string
	mode  fs.FileMode
	mtime time.Time
}

// tree records every file outside .git with content, mode and mtime: a restore must be exact.
func tree(t *testing.T, root string) map[string]fileState {
	t.Helper()
	out := map[string]fileState{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[p] = fileState{string(b), info.Mode(), info.ModTime()}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameTree(t *testing.T, root string, want map[string]fileState) {
	t.Helper()
	got := tree(t, root)
	if len(got) != len(want) {
		t.Fatalf("tree has %d files, want %d", len(got), len(want))
	}
	for p, w := range want {
		if g, ok := got[p]; !ok || g.data != w.data || g.mode != w.mode || !g.mtime.Equal(w.mtime) {
			t.Fatalf("%s changed: %+v, want %+v", p, g, w)
		}
	}
}

func verifyConfig(t *testing.T, root string, sc engine.Scanner) (Config, string) {
	t.Helper()
	cfg := config(t, []engine.Scanner{sc}, root)
	cfg.JournalDir = t.TempDir()
	return cfg, cfg.JournalDir
}

func TestVerifyFix(t *testing.T) {
	cases := []struct {
		name      string
		tests     bool
		patch     string
		keep      bool
		ids       []string
		proven    bool
		kept      bool
		reason    string // substring of the verdict
		wantAfter string // calc.go content when kept
	}{
		{name: "proven, keep false: restored", tests: true, patch: goodPatch, ids: []string{markerID}, proven: true, reason: "files are unchanged"},
		{name: "proven, keep true: kept", tests: true, patch: goodPatch, keep: true, ids: []string{markerID}, proven: true, kept: true,
			reason: "proven and kept", wantAfter: "package calc\n\n// checked\nfunc Add(a, b int) int { return a + b }\n"},
		{name: "failing tests: restored", tests: true, patch: failPatch, keep: true, reason: "not proven"},
		{name: "build error: restored", tests: true, patch: buildPatch, keep: true, reason: "not proven"},
		{name: "no tests: not proven, restored", tests: false, patch: goodPatch, keep: true, reason: "not proven"},
		{name: "target finding not fixed: restored", tests: true, patch: unfixPatch, keep: true, ids: []string{markerID}, reason: "not proven"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			root := goRepo(t, c.tests)
			before := tree(t, root)
			cfg, jdir := verifyConfig(t, root, &marker{})
			cs := connect(t, cfg)

			var res VerifyFixResult
			args := map[string]any{"patch": c.patch, "keep": c.keep, "finding_ids": c.ids}
			if msg := call(t, cs, "verify_fix", args, &res); msg != "" {
				t.Fatal(msg)
			}
			if res.Proven != c.proven || res.Kept != c.kept || res.Restored == c.kept || !strings.Contains(res.Verdict, c.reason) {
				t.Fatalf("proven %v kept %v restored %v verdict %q; reasons %q", res.Proven, res.Kept, res.Restored, res.Verdict, res.Proof.Outcome.Reasons)
			}
			if len(res.Proof.Changed) != 1 || res.Proof.Changed[0] != "calc/calc.go" {
				t.Fatalf("changed = %v", res.Proof.Changed)
			}
			if c.kept {
				if got := read(t, filepath.Join(root, "calc", "calc.go")); got != c.wantAfter {
					t.Fatalf("kept content = %q", got)
				}
				if res.Score.Before == nil || res.Score.Before.Fail != 1 || res.Score.Overall.Pass != 1 {
					t.Fatalf("score before → after = %+v → %+v", res.Score.Before, res.Score.Overall)
				}
			} else {
				sameTree(t, root, before)
			}
			if !c.tests && !strings.Contains(strings.Join(res.Proof.Outcome.Reasons, " "), "test") {
				t.Errorf("no-tests reason does not mention tests: %q", res.Proof.Outcome.Reasons)
			}
			for _, s := range res.Proof.Outcome.Tests {
				if !c.tests && s.Status == engine.StatusPass {
					t.Errorf("tests reported pass without a suite: %+v", s)
				}
			}
			if fixproof.Pending(root, jdir) {
				t.Fatal("journal left behind")
			}
		})
	}
}

// Every refusal happens before anything is written.
func TestVerifyFixRefusals(t *testing.T) {
	t.Run("inputs", func(t *testing.T) {
		t.Parallel()
		root := goRepo(t, true)
		outside := goRepo(t, true)
		before := tree(t, root)
		cfg, _ := verifyConfig(t, root, &marker{})
		cs := connect(t, cfg)
		cases := []struct {
			args map[string]any
			want string
		}{
			{map[string]any{"patch": ""}, "patch is required"},
			{map[string]any{"patch": "not a diff\n"}, "patch refused"},
			{map[string]any{"patch": goodPatch, "mode": "fast"}, `unknown mode "fast"`},
			{map[string]any{"patch": goodPatch, "timeout": "forever"}, "timeout"},
			{map[string]any{"patch": goodPatch, "timeout": "2h"}, "at most"},
			{map[string]any{"patch": goodPatch, "finding_ids": []string{"nope"}}, `finding "nope" is not in the current scan`},
			{map[string]any{"patch": goodPatch, "path": outside}, "outside the directories"},
			{map[string]any{"patch": goodPatch, "path": ".."}, "outside the directories"},
		}
		for _, c := range cases {
			var res VerifyFixResult
			if msg := call(t, cs, "verify_fix", c.args, &res); !strings.Contains(msg, c.want) {
				t.Errorf("%v: error %q, want %q", c.args, msg, c.want)
			}
		}
		sameTree(t, root, before)
	})

	t.Run("dirty target", func(t *testing.T) {
		t.Parallel()
		root := goRepo(t, true)
		write(t, filepath.Join(root, "calc", "calc.go"), calcSrc+"// unsaved work\n")
		before := tree(t, root)
		cfg, jdir := verifyConfig(t, root, &marker{})
		var res VerifyFixResult
		msg := call(t, connect(t, cfg), "verify_fix", map[string]any{"patch": goodPatch, "keep": true}, &res)
		if !strings.Contains(msg, "nothing was written") || !strings.Contains(msg, "commit") || strings.Contains(msg, "allow-dirty") {
			t.Fatalf("error %q", msg)
		}
		sameTree(t, root, before)
		if fixproof.Pending(root, jdir) {
			t.Fatal("journal written for a refused fix")
		}
	})

	t.Run("not a git repo", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		write(t, filepath.Join(root, "go.mod"), "module example.com/p\n\ngo 1.21\n")
		if err := os.MkdirAll(filepath.Join(root, "calc"), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(root, "calc", "calc.go"), calcSrc)
		before := tree(t, root)
		cfg, _ := verifyConfig(t, root, &marker{})
		var res VerifyFixResult
		if msg := call(t, connect(t, cfg), "verify_fix", map[string]any{"patch": goodPatch}, &res); !strings.Contains(msg, "nothing was written") {
			t.Fatalf("error %q", msg)
		}
		sameTree(t, root, before)
	})

	t.Run("pending journal", func(t *testing.T) {
		t.Parallel()
		root := goRepo(t, true)
		cfg, jdir := verifyConfig(t, root, &marker{})
		// Simulate a crash: an applied patch whose journal was never committed or restored.
		u, err := fixproof.Apply(context.Background(), root, []byte(goodPatch), fixproof.ApplyOptions{JournalDir: jdir})
		if err != nil {
			t.Fatal(err)
		}
		defer u.Restore()
		before := tree(t, root)
		var res VerifyFixResult
		msg := call(t, connect(t, cfg), "verify_fix", map[string]any{"patch": goodPatch}, &res)
		if !strings.Contains(msg, "shipwise fix --recover") || !strings.Contains(msg, "nothing was written") {
			t.Fatalf("error %q", msg)
		}
		sameTree(t, root, before)
		if !fixproof.Pending(root, jdir) {
			t.Fatal("the tool removed the pending journal; only --recover may")
		}
	})
}

// Cancelling the request mid-verification restores the tree exactly.
func TestVerifyFixCancelRestores(t *testing.T) {
	root := goRepo(t, true)
	before := tree(t, root)
	sc := &marker{block: true, blocked: make(chan struct{})}
	cfg, jdir := verifyConfig(t, root, sc)
	cs := connect(t, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "verify_fix", Arguments: map[string]any{"patch": goodPatch, "keep": true}})
		done <- err
	}()
	select {
	case <-sc.blocked: // the patch is applied and the re-scan is running
	case <-time.After(60 * time.Second):
		t.Fatal("verification never reached the re-scan")
	}
	if read(t, filepath.Join(root, "calc", "calc.go")) != calcSrc {
		t.Fatal("verification wrote to the original project")
	}
	// While the patch is applied, other calls on this project are refused instead of reading the
	// patched tree or mistaking the live journal for an interrupted fix.
	busy := []struct {
		tool string
		args map[string]any
		want string
	}{
		{"verify_fix", map[string]any{"patch": goodPatch}, "another verify_fix is running"},
		{"scan", nil, "verify_fix is running"},
		{"security_checklist", nil, "verify_fix is running"},
		{"explain_finding", map[string]any{"finding_id": markerID}, "verify_fix is running"},
	}
	for _, b := range busy {
		var out map[string]any
		if msg := call(t, cs, b.tool, b.args, &out); !strings.Contains(msg, b.want) {
			t.Errorf("%s during verify_fix: %q, want %q", b.tool, msg, b.want)
		}
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("cancelled call returned no error")
	}
	deadline := time.Now().Add(10 * time.Second)
	for fixproof.Pending(root, jdir) || read(t, filepath.Join(root, "calc", "calc.go")) != calcSrc {
		if time.Now().After(deadline) {
			t.Fatal("tree not restored after cancel")
		}
		time.Sleep(20 * time.Millisecond)
	}
	sameTree(t, root, before)
}

// overlapper starts and ends a verify_fix run in the middle of its own scan.
type overlapper struct{ s *server }

func (o overlapper) Name() string                { return "overlap" }
func (o overlapper) Applies(engine.Project) bool { return true }
func (o overlapper) Scan(_ context.Context, p engine.Project) engine.Result {
	if err := o.s.verifyStart(p.Root); err != nil {
		panic(err)
	}
	o.s.verifyEnd(p.Root)
	return engine.Result{Tool: "overlap", Status: engine.StatusPass}
}

// A scan that overlapped a verify_fix run is refused and not cached.
func TestScanOverlappingVerifyNotCached(t *testing.T) {
	roots, err := NewRoots([]string{t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	s := &server{cache: map[string]report.Report{}, verifying: map[string]bool{}, gen: map[string]int{}}
	s.cfg = Config{Roots: roots, Scanners: []engine.Scanner{overlapper{s}}, Timeout: time.Minute}
	if _, _, err := s.scan(context.Background(), nil, ScanArgs{}); err == nil || !strings.Contains(err.Error(), "scan again") {
		t.Fatalf("err = %v", err)
	}
	if len(s.cache) != 0 {
		t.Fatal("overlapping scan was cached")
	}
}

func TestVerifyFixRequiresApproval(t *testing.T) {
	for _, version := range []string{"", "2025-11-25"} {
		t.Run(version, func(t *testing.T) {
			root := goRepo(t, true)
			before := tree(t, root)
			cfg, journal := verifyConfig(t, root, &marker{})
			prompted := false
			cs := connectWithOptions(t, cfg, &sdk.ClientOptions{
				ElicitationHandler: func(_ context.Context, req *sdk.ElicitRequest) (*sdk.ElicitResult, error) {
					prompted = true
					if !strings.Contains(req.Params.Message, goodPatch) || !strings.Contains(req.Params.Message, "Risk:") {
						t.Errorf("approval did not show the exact patch and finding: %q", req.Params.Message)
					}
					return &sdk.ElicitResult{Action: "decline"}, nil
				},
			}, &sdk.ClientSessionOptions{ProtocolVersion: version})
			var res VerifyFixResult
			msg := call(t, cs, "verify_fix", map[string]any{"patch": goodPatch, "keep": true, "finding_ids": []string{markerID}}, &res)
			if !strings.Contains(msg, "did not approve") || !prompted || fixproof.Pending(root, journal) {
				t.Fatalf("declined fix: prompt %v, result %+v, error %q", prompted, res, msg)
			}
			sameTree(t, root, before)
		})
	}
	t.Run("unsupported host", func(t *testing.T) {
		root := goRepo(t, true)
		cfg, journal := verifyConfig(t, root, &marker{})
		var res VerifyFixResult
		msg := call(t, connectWithOptions(t, cfg, nil), "verify_fix", map[string]any{"patch": goodPatch, "keep": true}, &res)
		if !strings.Contains(msg, "cannot display an approval form") || fixproof.Pending(root, journal) ||
			read(t, filepath.Join(root, "calc", "calc.go")) != calcSrc {
			t.Fatalf("unsupported approval host result %+v, error %q", res, msg)
		}
	})
}

func TestVerifyFixAnnotations(t *testing.T) {
	cs := connect(t, config(t, nil, t.TempDir()))
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if tool.Name != "verify_fix" {
			continue
		}
		a := tool.Annotations
		if a == nil || a.ReadOnlyHint || a.DestructiveHint == nil || !*a.DestructiveHint || a.IdempotentHint {
			t.Fatalf("annotations = %+v", a)
		}
		for _, s := range []string{"explicit approval", "temporary copy", "keep:true", "interactive Shipwise CLI"} {
			if !strings.Contains(tool.Description, s) {
				t.Errorf("description lacks %q", s)
			}
		}
		return
	}
	t.Fatal("verify_fix not listed")
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
