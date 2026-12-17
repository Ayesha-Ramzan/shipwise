package mcp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Roots is the allow-list of directories the server may read. Every path a client sends is
// resolved to its real location (symlinks followed) and must lie inside one of them, so a client
// cannot use "..", an absolute path or a symlink to make Shipwise read the rest of the disk.
type Roots []string

// NewRoots resolves each directory to an absolute, symlink-free path. The first one is the base
// for relative paths.
func NewRoots(dirs []string) (Roots, error) {
	if len(dirs) == 0 {
		return nil, errors.New("no root directory")
	}
	out := make(Roots, 0, len(dirs))
	for _, d := range dirs {
		real, err := realDir(d)
		if err != nil {
			return nil, fmt.Errorf("root %q: %w", d, err)
		}
		out = append(out, real)
	}
	return out, nil
}

// Resolve returns the real directory for a client-supplied path, or an error when it does not
// exist, is not a directory, or lies outside every root. An empty path means the first root.
func (r Roots) Resolve(path string) (string, error) {
	real, err := r.ResolveEntry(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%q is not a directory", path)
	}
	return real, nil
}

// ResolveEntry resolves a directory or regular file confined to the configured roots.
func (r Roots) ResolveEntry(path string) (string, error) {
	if len(r) == 0 {
		return "", errors.New("no root directory")
	}
	if path == "" {
		path = "."
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(r[0], path)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	for _, root := range r {
		if within(root, real) {
			info, err := os.Stat(real)
			if err != nil {
				return "", err
			}
			if !info.IsDir() && !info.Mode().IsRegular() {
				return "", fmt.Errorf("%q is neither a directory nor a regular file", path)
			}
			return real, nil
		}
	}
	return "", fmt.Errorf("%q is outside the directories this server may read (%s); start the server with --root to allow it", path, strings.Join(r, ", "))
}

func realDir(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%q does not exist or cannot be read", path)
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("%q cannot be read", path)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%q is not a directory", path)
	}
	return real, nil
}

// within reports whether target is root or below it. Both must be absolute and symlink-free.
func within(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}
