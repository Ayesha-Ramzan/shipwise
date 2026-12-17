package fixproof

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCopyTreeIncludesDependenciesAndSkipsGit(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	writeFiles(t, src, map[string]string{
		"package.json":          "{\"name\":\"x\"}\n",
		"node_modules/dep/a.js": "installed\n",
		"tests/a.test.js":       "test\n",
		".git/config":           "[core]\n",
	})
	if err := CopyTree(context.Background(), src, dst); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"package.json", "node_modules/dep/a.js", "tests/a.test.js"} {
		if _, err := os.Stat(filepath.Join(dst, filepath.FromSlash(rel))); err != nil {
			t.Errorf("%s not copied: %v", rel, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dst, ".git")); !os.IsNotExist(err) {
		t.Errorf(".git should be skipped, stat err = %v", err)
	}
}
