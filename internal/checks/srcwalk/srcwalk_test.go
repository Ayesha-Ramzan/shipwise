package srcwalk

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCollect(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("app.js", "x")
	write("src/a.py", "y")
	write("Dockerfile", "FROM x")
	write(".github/workflows/ci.yml", "z")
	write("node_modules/dep/index.js", "no")
	write(".git/hooks/x.js", "no")
	write("venv/lib/a.py", "no")
	write("pyenv/pyvenv.cfg", "home")
	write("pyenv/lib/a.py", "no")
	write("dist/bundle.js", "no")
	write(".idea/x.js", "no")
	write("big.js", strings.Repeat("x", MaxFileBytes+1))
	if err := os.Symlink(filepath.Join(dir, "app.js"), filepath.Join(dir, "link.js")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	res, err := Collect(dir, func(name string) bool { return IsSource(name) || name == "Dockerfile" || name == "ci.yml" })
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.Files {
		got = append(got, f.Rel)
	}
	want := []string{".github/workflows/ci.yml", "Dockerfile", "app.js", "src/a.py"}
	if !slices.Equal(got, want) {
		t.Fatalf("files = %v, want %v", got, want)
	}
	notes := strings.Join(res.Notes, "; ")
	for _, w := range []string{"big.js: not read, over 1 MiB", "link.js: not a regular file"} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes %q lack %q", notes, w)
		}
	}
	if _, err := Collect(filepath.Join(dir, "missing"), IsSource); err == nil {
		t.Error("missing root must be an error")
	}
	if _, err := Collect(filepath.Join(dir, "app.js"), IsSource); err == nil {
		t.Error("a file is not a root")
	}
}

func TestLang(t *testing.T) {
	for name, want := range map[string]string{"a.js": "js", "a.MJS": "js", "a.tsx": "js", "a.py": "py", "a.go": "", "package.json": "", "README": ""} {
		if got := Lang(name); got != want {
			t.Errorf("Lang(%q) = %q, want %q", name, got, want)
		}
	}
}
