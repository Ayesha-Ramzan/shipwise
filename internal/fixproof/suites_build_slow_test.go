//go:build slow

package fixproof

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// TestGoBuildWritesNothing is the regression test for #45: the Go build step used to leave the
// executable of a single-main-package module in the project root, even after a restored fix.
// It needs the real toolchain (only `go build` itself knows what it writes), so it is a slow test;
// the default suite pins the argv instead (TestGoBuildArgvDiscardsOutput).
func TestGoBuildWritesNothing(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	tests := []struct {
		name     string
		files    map[string]string
		wantExit int
	}{
		{
			name: "single main package",
			files: map[string]string{
				"go.mod":  "module example.com/single\n\ngo 1.21\n",
				"main.go": "package main\n\nfunc main() {}\n",
			},
		},
		{
			name: "several packages and commands",
			files: map[string]string{
				"go.mod":        "module example.com/multi\n\ngo 1.21\n",
				"cmd/a/main.go": "package main\n\nfunc main() {}\n",
				"cmd/b/main.go": "package main\n\nfunc main() {}\n",
				"lib/lib.go":    "package lib\n\nfunc X() int { return 1 }\n",
			},
		},
		{
			name: "broken build still fails",
			files: map[string]string{
				"go.mod":  "module example.com/broken\n\ngo 1.21\n",
				"main.go": "package main\n\nfunc main() { undefined() }\n",
			},
			wantExit: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for name, content := range tt.files {
				p := filepath.Join(root, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			before := listFiles(t, root)

			c := goSuite{}.build(nil)
			res := runArgv(context.Background(), root, nil, c.argv...)
			if res.Exit != tt.wantExit {
				t.Fatalf("%v exit %d, want %d\n%s", c.argv, res.Exit, tt.wantExit, res.Output)
			}
			if after := listFiles(t, root); !slices.Equal(before, after) {
				t.Errorf("build step changed the project files:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

func listFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	return files
}
