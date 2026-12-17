//go:build e2e

package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// fileState is what "byte-for-byte unchanged" means here: content and permission bits.
type fileState struct {
	sum  string
	mode fs.FileMode
}

// TestFixPatch proves `shipwise fix --patch` end to end on a git copy of clean-go: a patch that
// passes build, tests and re-scan is kept; one that breaks a test is reverted exactly; a dirty
// target is refused before anything is written.
func TestFixPatch(t *testing.T) {
	cases := []struct {
		name     string
		patch    string
		dirty    bool
		wantCode int
		kept     bool
	}{
		{name: "good patch is kept", patch: "clean-go-good.diff", wantCode: 0, kept: true},
		{name: "failing test reverts", patch: "clean-go-bad.diff", wantCode: 1},
		{name: "dirty target is refused", patch: "clean-go-good.diff", dirty: true, wantCode: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := gitFixture(t, "clean-go")
			if tc.dirty {
				appendFile(t, filepath.Join(dir, "main.go"), "// uncommitted edit\n")
			}
			before := treeState(t, dir)
			patch, err := filepath.Abs(filepath.Join("testdata", tc.patch))
			if err != nil {
				t.Fatal(err)
			}

			code, out := runShipwise(t, 5*time.Minute, "fix", "--online", "--patch", patch, "--yes", dir)
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d\n%s", code, tc.wantCode, out)
			}
			after := treeState(t, dir)
			assertNoJournal(t, dir)

			if !tc.kept {
				assertSameTree(t, before, after)
				return
			}
			changed := diffTrees(before, after)
			if len(changed) != 1 || changed[0] != "main.go" {
				t.Fatalf("kept fix changed %v, want only main.go\n%s", changed, out)
			}
			if got := gitStatus(t, dir); got != " M main.go" {
				t.Errorf("git status = %q, want only main.go modified", got)
			}
		})
	}
}

// TestFixUpgradeLodash runs the automatic dependency upgrade on node-express. Its outcome depends
// on the OSV database (scanners #37 picks a target with no known advisory), so a refused upgrade
// is gated unless SHIPWISE_E2E_REQUIRE_TOOLS lists "lodash-upgrade". Either way the invariant holds:
// a kept upgrade changes only package.json and package-lock.json, a refused one changes nothing.
func TestFixUpgradeLodash(t *testing.T) {
	if _, err := exec.LookPath("npm"); err != nil {
		t.Skip("npm not on PATH: the upgrade proof needs the project's own npm")
	}
	required := requiredTools(os.Getenv("SHIPWISE_E2E_REQUIRE_TOOLS"))
	dir := gitFixture(t, "node-express")

	id := lodashFindingID(t, dir)
	if id == "" {
		if required("lodash-upgrade") {
			t.Fatal("no osv-scanner finding for lodash@4.17.15 to fix")
		}
		t.Skip("GATED lodash-upgrade: osv-scanner reported no lodash@4.17.15 finding (tool not run?)")
	}
	before := treeState(t, dir)

	code, out := runShipwise(t, 10*time.Minute, "fix", "--online", "--finding", id, "--yes", dir)
	after := treeState(t, dir)
	assertNoJournal(t, dir)
	t.Logf("shipwise fix --finding exit %d\n%s", code, tail(out, 25))

	switch code {
	case 0:
		changed := diffTrees(before, after)
		for _, f := range changed {
			if f != "package.json" && f != "package-lock.json" {
				t.Errorf("kept upgrade changed %s; only package.json and package-lock.json may change", f)
			}
		}
		manifest, err := os.ReadFile(filepath.Join(dir, "package.json"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(manifest), `"lodash": "4.17.15"`) {
			t.Errorf("exit 0 but package.json still pins lodash 4.17.15")
		}
		if _, err := os.Stat(filepath.Join(dir, "node_modules")); err == nil {
			t.Errorf("the upgrade must not install into the user's tree (node_modules created)")
		}
	case 1:
		assertSameTree(t, before, after)
		if required("lodash-upgrade") {
			t.Errorf("lodash upgrade was not kept (required by SHIPWISE_E2E_REQUIRE_TOOLS)")
		} else {
			t.Logf("GATED lodash-upgrade: not proven, project unchanged (expected until scanners #37)")
		}
	default:
		t.Fatalf("exit %d, want 0 (kept) or 1 (not proven)", code)
	}
}

// gitFixture copies a fixture to a temp dir and commits it, so fix's dirty-tree check passes.
func gitFixture(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "testdata", "fixtures", name))); err != nil {
		t.Fatalf("copying fixture: %v", err)
	}
	git(t, dir, "init", "-q")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "fixture")
	return dir
}

// git runs with a fixed identity and no signing, so CI runners without git config work.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	argv := append([]string{"-C", dir, "-c", "user.name=shipwise-e2e", "-c", "user.email=e2e@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)
	out, err := exec.Command("git", argv...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func gitStatus(t *testing.T, dir string) string {
	t.Helper()
	return strings.TrimRight(git(t, dir, "status", "--porcelain", "--untracked-files=all"), "\n")
}

func runShipwise(t *testing.T, limit time.Duration, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(os.Environ(), "NO_COLOR=1")
	cmd.Stdin = nil // no TTY: --yes must be enough, never a prompt
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("shipwise %v did not finish within %s\n%s", args, limit, out)
	}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, string(out)
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), string(out)
	default:
		t.Fatalf("running shipwise %v: %v", args, err)
		return -1, ""
	}
}

// lodashFindingID scans dir and returns the ID of osv-scanner's lodash@4.17.15 finding, if any.
func lodashFindingID(t *testing.T, dir string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "scan.json")
	if code, text := runShipwise(t, 10*time.Minute, "scan", "--online", "--format", "json", "--output", out, dir); code != 0 && code != 1 {
		t.Fatalf("scan exit %d\n%s", code, text)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		if f.Tool == "osv-scanner" && strings.Contains(f.Title, "lodash@4.17.15") {
			return f.ID
		}
	}
	return ""
}

// treeState records every file outside .git (relative path → content hash and mode).
func treeState(t *testing.T, root string) map[string]fileState {
	t.Helper()
	state := map[string]fileState{}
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
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		sum := sha256.Sum256(data)
		state[filepath.ToSlash(rel)] = fileState{sum: hex.EncodeToString(sum[:]), mode: info.Mode().Perm()}
		return nil
	})
	if err != nil {
		t.Fatalf("reading tree: %v", err)
	}
	return state
}

// diffTrees lists files added, removed or changed between two states, sorted.
func diffTrees(before, after map[string]fileState) []string {
	var changed []string
	for p, b := range before {
		if a, ok := after[p]; !ok || a != b {
			changed = append(changed, p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			changed = append(changed, p)
		}
	}
	sort.Strings(changed)
	return changed
}

func assertSameTree(t *testing.T, before, after map[string]fileState) {
	t.Helper()
	if changed := diffTrees(before, after); len(changed) > 0 {
		t.Errorf("project changed but must be byte-for-byte as before: %v", changed)
	}
}

// assertNoJournal checks that fixproof left no crash journal for this project. The path mirrors
// internal/fixproof.journalPath: <user cache>/shipwise/fixproof/<first 8 bytes of sha256(real root)>.json.
func assertNoJournal(t *testing.T, root string) {
	t.Helper()
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	real, err = filepath.Abs(real)
	if err != nil {
		t.Fatal(err)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Skipf("no user cache dir: %v", err)
	}
	sum := sha256.Sum256([]byte(real))
	journal := filepath.Join(cache, "shipwise", "fixproof", hex.EncodeToString(sum[:8])+".json")
	if _, err := os.Stat(journal); err == nil {
		t.Errorf("fix left its journal behind: %s", journal)
	}
}

func appendFile(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := fmt.Fprint(f, text); err != nil {
		t.Fatal(err)
	}
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
