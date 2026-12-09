package fixproof

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// newRepo makes a committed git repo with the given files; mode 0o755 for names ending in ".sh".
func newRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	writeFiles(t, root, files)
	git(t, root, "init", "-q")
	git(t, root, "add", "-A")
	git(t, root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "init")
	return root
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := fs.FileMode(0o644)
		if filepath.Ext(name) == ".sh" {
			mode = 0o755
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
}

func git(t *testing.T, root string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// fileState captures everything Restore promises to bring back.
type fileState struct {
	data  string
	mode  fs.FileMode
	mtime time.Time
}

func treeState(t *testing.T, root string) map[string]fileState {
	t.Helper()
	st := map[string]fileState{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		rel, _ := filepath.Rel(root, p)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		fsx := fileState{mode: info.Mode()}
		if info.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			fsx.data, fsx.mtime = string(b), info.ModTime()
		}
		st[filepath.ToSlash(rel)] = fsx
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func assertSameTree(t *testing.T, root string, want map[string]fileState) {
	t.Helper()
	got := treeState(t, root)
	if !maps.EqualFunc(got, want, func(a, b fileState) bool {
		return a.data == b.data && a.mode == b.mode && a.mtime.Equal(b.mtime)
	}) {
		t.Fatalf("tree not restored exactly:\n got %v\nwant %v", got, want)
	}
}

var baseFiles = map[string]string{
	"app.js":    "const a = 1\nconst b = 2\n",
	"run.sh":    "#!/bin/sh\necho hi\n",
	"old.txt":   "bye\n",
	"README.md": "readme\n",
}

// multiPatch modifies app.js and run.sh (0755), deletes old.txt and creates new/dir/file.txt.
const multiPatch = `--- a/app.js
+++ b/app.js
@@ -1,2 +1,2 @@
 const a = 1
-const b = 2
+const b = 3
--- a/run.sh
+++ b/run.sh
@@ -1,2 +1,2 @@
 #!/bin/sh
-echo hi
+echo hello
--- a/old.txt
+++ /dev/null
@@ -1 +0,0 @@
-bye
--- /dev/null
+++ b/new/dir/file.txt
@@ -0,0 +1 @@
+created
`

func TestApplyThenRestoreIsExact(t *testing.T) {
	root := newRepo(t, baseFiles)
	// An old mtime makes a lost mtime visible.
	past := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	for name := range baseFiles {
		os.Chtimes(filepath.Join(root, name), past, past)
	}
	before := treeState(t, root)
	jdir := t.TempDir()

	u, err := Apply(context.Background(), root, []byte(multiPatch), ApplyOptions{JournalDir: jdir})
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, root, "app.js"); got != "const a = 1\nconst b = 3\n" {
		t.Fatalf("app.js = %q", got)
	}
	if info, _ := os.Stat(filepath.Join(root, "run.sh")); info.Mode().Perm() != 0o755 {
		t.Fatalf("patched run.sh lost its mode: %v", info.Mode())
	}
	if _, err := os.Stat(filepath.Join(root, "old.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("old.txt not deleted")
	}
	if readFile(t, root, "new/dir/file.txt") != "created\n" {
		t.Fatal("new file not created")
	}
	if !Pending(root, jdir) {
		t.Fatal("journal must exist while the change is unproven")
	}
	if want := []string{"app.js", "run.sh", "old.txt", "new/dir/file.txt"}; !equalStrings(u.Files(), want) {
		t.Fatalf("Files() = %v, want %v", u.Files(), want)
	}

	if err := u.Restore(); err != nil {
		t.Fatal(err)
	}
	assertSameTree(t, root, before)
	if Pending(root, jdir) {
		t.Fatal("journal left after Restore")
	}
	if err := u.Restore(); err != nil {
		t.Fatalf("second Restore must be a no-op: %v", err)
	}
}

func TestApplyCommitKeeps(t *testing.T) {
	root := newRepo(t, baseFiles)
	jdir := t.TempDir()
	u, err := Apply(context.Background(), root, []byte(multiPatch), ApplyOptions{JournalDir: jdir})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	if Pending(root, jdir) || readFile(t, root, "run.sh") != "#!/bin/sh\necho hello\n" {
		t.Fatal("commit must keep the change and drop the journal")
	}
	if err := u.Restore(); err != nil || readFile(t, root, "run.sh") != "#!/bin/sh\necho hello\n" {
		t.Fatal("Restore after Commit must be a no-op")
	}
}

func TestApplyRefusesWithoutWriting(t *testing.T) {
	outside := t.TempDir()
	cases := []struct {
		name  string
		setup func(t *testing.T, root string)
		patch string
		opts  ApplyOptions
		want  error
	}{
		{
			name: "dirty target",
			setup: func(t *testing.T, root string) {
				writeFiles(t, root, map[string]string{"app.js": "const a = 1\nconst b = 2\n// mine\n"})
			},
			patch: multiPatch, want: ErrDirty,
		},
		{
			name: "untracked file in the way counts as dirty",
			setup: func(t *testing.T, root string) {
				os.Remove(filepath.Join(root, "old.txt"))
				git(t, root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qam", "rm")
				writeFiles(t, root, map[string]string{"old.txt": "bye\n"})
			},
			patch: "--- a/old.txt\n+++ b/old.txt\n@@ -1 +1 @@\n-bye\n+ciao\n", want: ErrDirty,
		},
		{
			name:  "not a git repo",
			setup: func(t *testing.T, root string) { os.RemoveAll(filepath.Join(root, ".git")) },
			patch: multiPatch, want: ErrDirty,
		},
		{
			name:  "second hunk mismatch leaves first file untouched",
			patch: "--- a/app.js\n+++ b/app.js\n@@ -1 +1 @@\n-const a = 1\n+const a = 9\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-something else\n+x\n",
			want:  ErrPatch,
		},
		{
			name:  "create over existing file",
			patch: "--- /dev/null\n+++ b/README.md\n@@ -0,0 +1 @@\n+x\n", want: ErrPatch,
		},
		{
			name: "symlinked dir escaping the project",
			setup: func(t *testing.T, root string) {
				if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
					t.Skip(err)
				}
			},
			patch: "--- /dev/null\n+++ b/link/evil.txt\n@@ -0,0 +1 @@\n+x\n", opts: ApplyOptions{AllowDirty: true}, want: ErrPatch,
		},
		{
			name: "symlink file target",
			setup: func(t *testing.T, root string) {
				if err := os.Symlink(filepath.Join(root, "README.md"), filepath.Join(root, "ln.md")); err != nil {
					t.Skip(err)
				}
			},
			patch: "--- a/ln.md\n+++ b/ln.md\n@@ -1 +1 @@\n-readme\n+x\n", opts: ApplyOptions{AllowDirty: true}, want: ErrPatch,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := newRepo(t, baseFiles)
			if c.setup != nil {
				c.setup(t, root)
			}
			before := treeState(t, root)
			jdir := t.TempDir()
			c.opts.JournalDir = jdir
			_, err := Apply(context.Background(), root, []byte(c.patch), c.opts)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			assertSameTree(t, root, before)
			if Pending(root, jdir) {
				t.Fatal("refused apply must not leave a journal")
			}
			if entries, _ := os.ReadDir(outside); len(entries) != 0 {
				t.Fatal("wrote outside the project")
			}
		})
	}
}

func TestApplyAllowDirty(t *testing.T) {
	root := newRepo(t, baseFiles)
	os.RemoveAll(filepath.Join(root, ".git"))
	u, err := Apply(context.Background(), root, []byte(multiPatch), ApplyOptions{AllowDirty: true, JournalDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	u.Restore()
}

func TestApplyInterruptedMidWayRestores(t *testing.T) {
	root := newRepo(t, baseFiles)
	before := treeState(t, root)
	jdir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Ctrl-C after the first file is written.
	opts := ApplyOptions{JournalDir: jdir, afterWrite: func(i int) {
		if i == 0 {
			cancel()
		}
	}}
	_, err := Apply(ctx, root, []byte(multiPatch), opts)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	assertSameTree(t, root, before)
	if Pending(root, jdir) {
		t.Fatal("journal left after an interrupted apply was restored")
	}
}

func TestApplyWriteFailureRestores(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	root := newRepo(t, map[string]string{"a.txt": "a\n", "ro/b.txt": "b\n"})
	ro := filepath.Join(root, "ro")
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(ro, 0o755) })
	before := treeState(t, root)
	patch := "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+A\n--- a/ro/b.txt\n+++ b/ro/b.txt\n@@ -1 +1 @@\n-b\n+B\n"
	if _, err := Apply(context.Background(), root, []byte(patch), ApplyOptions{JournalDir: t.TempDir()}); err == nil {
		t.Fatal("write into a read-only dir must fail")
	}
	assertSameTree(t, root, before)
}

func TestCrashThenRecover(t *testing.T) {
	root := newRepo(t, baseFiles)
	before := treeState(t, root)
	jdir := t.TempDir()
	// A crash (kill -9) after Apply: the Undo value is simply lost.
	if _, err := Apply(context.Background(), root, []byte(multiPatch), ApplyOptions{JournalDir: jdir}); err != nil {
		t.Fatal(err)
	}
	if !Pending(root, jdir) {
		t.Fatal("no journal to recover from")
	}
	if _, err := Apply(context.Background(), root, []byte(multiPatch), ApplyOptions{JournalDir: jdir, AllowDirty: true}); !errors.Is(err, ErrPending) {
		t.Fatalf("a new fix over an unrecovered one: err = %v, want ErrPending", err)
	}
	ok, err := Recover(root, jdir)
	if !ok || err != nil {
		t.Fatalf("Recover = %v, %v", ok, err)
	}
	assertSameTree(t, root, before)
	if ok, err := Recover(root, jdir); ok || err != nil {
		t.Fatalf("second Recover = %v, %v; want nothing to do", ok, err)
	}
}

func readFile(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
