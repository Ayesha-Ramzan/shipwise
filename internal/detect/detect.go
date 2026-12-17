// Package detect learns a project's languages and frameworks from its manifest files, so the
// engine only runs scanners that apply.
package detect

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// skipDirs are never searched: dependencies and build output describe other people's code, and
// would make e.g. every project with a node_modules/express look like an Express app.
var skipDirs = map[string]bool{
	"node_modules": true, "vendor": true, "venv": true, "env": true, "__pycache__": true,
	"dist": true, "build": true, "target": true, "testdata": true, "fixtures": true,
}

// Detect discovers project manifests without reading source files or executing project code.
func Detect(root string) engine.Project {
	return DetectContext(context.Background(), root)
}

func DetectContext(ctx context.Context, root string) engine.Project {
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	dirs, err := ProjectDirs(ctx, root)
	found := &stack{langs: map[string]bool{}, fws: map[string]bool{}}
	project := engine.Project{Root: root}
	if err != nil {
		project.DetectionNote = err.Error()
	}
	if work, err := os.OpenRoot(root); err == nil {
		defer work.Close()
		for _, dir := range dirs {
			found.scanDir(work, dir)
		}
	}
	project.Languages, project.Frameworks = sorted(found.langs), sorted(found.fws)
	return project
}

var manifests = map[string]bool{
	"package.json": true, "requirements.txt": true, "pyproject.toml": true,
	"setup.py": true, "setup.cfg": true, "pytest.ini": true,
	"go.mod": true, "Cargo.toml": true, "Dockerfile": true,
}

// ProjectDirs returns relative directories with manifests. It always includes the project root.
func ProjectDirs(ctx context.Context, root string) ([]string, error) {
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	const maxEntries = 50000
	dirs := map[string]bool{".": true}
	seen := 0
	var incomplete error
	err = filepath.WalkDir(real, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if incomplete == nil {
				incomplete = err
			}
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		seen++
		if seen > maxEntries {
			return fmt.Errorf("manifest discovery stopped after %d entries", maxEntries)
		}
		if d.IsDir() && path != real && (strings.HasPrefix(d.Name(), ".") || skipDirs[d.Name()]) {
			return fs.SkipDir
		}
		if d.Type().IsRegular() && manifests[d.Name()] {
			rel, err := filepath.Rel(real, filepath.Dir(path))
			if err != nil {
				return err
			}
			dirs[rel] = true
		}
		return nil
	})
	if err == nil {
		err = incomplete
	}
	return sorted(dirs), err
}

type stack struct{ langs, fws map[string]bool }

func (s *stack) scanDir(root *os.Root, dir string) {
	read := func(name string) ([]byte, bool) {
		name = filepath.Join(dir, name)
		info, err := root.Lstat(name)
		const maxManifest = 1 << 20
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxManifest {
			return nil, false
		}
		f, err := root.Open(name)
		if err != nil {
			return nil, false
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
		return data, err == nil && len(data) <= maxManifest
	}
	has := func(name string) bool {
		info, err := root.Lstat(filepath.Join(dir, name))
		return err == nil && info.Mode().IsRegular()
	}
	if data, ok := read("package.json"); ok {
		s.packageJSON(data, has("tsconfig.json"))
	}
	if data, ok := read("requirements.txt"); ok {
		s.langs["python"] = true
		s.pythonDeps(requirementNames(string(data)))
	}
	if data, ok := read("pyproject.toml"); ok {
		s.langs["python"] = true
		s.pythonDeps(pyprojectNames(string(data)))
	}
	if has("go.mod") {
		s.langs["go"] = true
	}
	if has("Cargo.toml") {
		s.langs["rust"] = true
	}
	if has("Dockerfile") {
		s.fws["docker"] = true
	}
}

var jsFrameworks = map[string]string{
	"react": "react", "next": "nextjs", "express": "express", "prisma": "prisma", "@prisma/client": "prisma",
}

func (s *stack) packageJSON(data []byte, hasTSConfig bool) {
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(data, &pkg) != nil {
		return
	}
	s.langs["javascript"] = true
	if hasTSConfig {
		s.langs["typescript"] = true
	}
	for _, deps := range []map[string]string{pkg.Dependencies, pkg.DevDependencies} {
		for name := range deps {
			if fw, ok := jsFrameworks[name]; ok {
				s.fws[fw] = true
			}
			if name == "typescript" {
				s.langs["typescript"] = true
			}
		}
	}
}

var pyFrameworks = map[string]bool{"flask": true, "django": true, "fastapi": true}

func (s *stack) pythonDeps(names []string) {
	for _, n := range names {
		if pyFrameworks[n] {
			s.fws[n] = true
		}
	}
}

// requirementNames returns the normalized package names in a requirements.txt.
func requirementNames(content string) []string {
	var names []string
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '-' {
			continue // comments and pip options (-r, -e, --index-url)
		}
		if i := strings.IndexAny(line, "<>=!~;[ @\t"); i >= 0 {
			line = line[:i]
		}
		names = append(names, normalizePy(line))
	}
	return names
}

// pyprojectDep matches a dependency name at the start of a PEP 508 string ("flask>=2", "Django")
// or as a Poetry table key (`fastapi = "^0.110"`). The standard library has no TOML parser and a
// dependency is not worth it for three framework names, so this is a deliberate text heuristic.
var pyprojectDep = regexp.MustCompile(`(?m)(?:["']|^\s*)([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:[<>=!~;\[]|["']|$)`)

func pyprojectNames(content string) []string {
	var names []string
	for _, m := range pyprojectDep.FindAllStringSubmatch(content, -1) {
		names = append(names, normalizePy(m[1]))
	}
	return names
}

// normalizePy applies PEP 503 name normalization (case and separators).
func normalizePy(name string) string {
	return strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(name))
}

func sorted(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
