// Package srcwalk collects the project files a built-in check reads. It only reads: it never runs
// project code, follows no symlinks, and says what it left out, so a check can report a gap
// instead of a false pass.
package srcwalk

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// File is one collected file: Rel is the slash-separated path under the root.
type File struct {
	Rel  string
	Data []byte
}

const (
	// MaxFileBytes: bigger files are bundles or data, not hand-written source.
	MaxFileBytes = 1 << 20
	// maxFiles bounds one walk; a project with more is reported as partly read.
	maxFiles       = 50000
	maxSourceBytes = 64 << 20
)

// Result of a walk.
type Result struct {
	Files []File
	Notes []string // what was not read, one line each
}

// Collect reads every regular file under root whose base name match accepts. Dependency, VCS,
// build-output and Python environment folders are skipped (they are not the project's own code).
func Collect(root string, match func(name string) bool) (Result, error) {
	return CollectContext(context.Background(), root, match)
}

func CollectContext(ctx context.Context, root string, match func(name string) bool) (Result, error) {
	var res Result
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return res, err
	}
	root = real
	info, err := os.Stat(root)
	if err != nil {
		return res, err
	}
	if !info.IsDir() {
		return res, fmt.Errorf("%s is not a directory", root)
	}
	work, err := os.OpenRoot(root)
	if err != nil {
		return res, err
	}
	defer work.Close()
	seen, total := 0, 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rel := Rel(root, path)
		if err != nil {
			if path == root {
				return err
			}
			res.Notes = append(res.Notes, fmt.Sprintf("%s: %v", rel, err))
			return nil
		}
		if d.IsDir() {
			if path != root && skipDir(path, d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !match(d.Name()) {
			return nil
		}
		if seen++; seen > maxFiles {
			res.Notes = append(res.Notes, fmt.Sprintf("stopped after %d files", maxFiles))
			return fs.SkipAll
		}
		if !d.Type().IsRegular() {
			res.Notes = append(res.Notes, rel+": not a regular file (symlinks are not followed)")
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("%s: %v", rel, err))
			return nil
		}
		if fi.Size() > MaxFileBytes {
			res.Notes = append(res.Notes, rel+": not read, over 1 MiB")
			return nil
		}
		f, err := work.Open(filepath.FromSlash(rel))
		if err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("%s: %v", rel, err))
			return nil
		}
		data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
		f.Close()
		if err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("%s: %v", rel, err))
			return nil
		}
		if len(data) > MaxFileBytes {
			res.Notes = append(res.Notes, rel+": not read, over 1 MiB")
			return nil
		}
		if total+len(data) > maxSourceBytes {
			res.Notes = append(res.Notes, "stopped after reaching the 64 MiB source budget")
			return fs.SkipAll
		}
		total += len(data)
		res.Files = append(res.Files, File{Rel: rel, Data: data})
		return nil
	})
	return res, err
}

// Rel is path relative to root with forward slashes.
func Rel(root, path string) string {
	r, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(r)
}

func skipDir(path, name string) bool {
	switch name {
	case "node_modules", ".git", "venv", ".venv", "site-packages", "__pycache__", ".tox",
		"dist", "build", ".next", ".nuxt", "coverage", "vendor":
		return true
	}
	// Tool caches and editor folders (.cache, .idea, .vscode, .pytest_cache, …).
	if strings.HasPrefix(name, ".") && name != ".github" && name != ".devcontainer" {
		return true
	}
	_, err := os.Stat(filepath.Join(path, "pyvenv.cfg"))
	return err == nil
}

// IsSource reports a JavaScript/TypeScript or Python source file name.
func IsSource(name string) bool { return Lang(name) != "" }

// Lang is "js" for JavaScript/TypeScript source, "py" for Python, "" for anything else.
func Lang(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx":
		return "js"
	case ".py":
		return "py"
	}
	return ""
}
