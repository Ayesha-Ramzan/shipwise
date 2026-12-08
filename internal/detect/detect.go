// Package detect learns a project's languages and frameworks from its manifest files, so the
// engine only runs scanners that apply.
package detect

import (
	"bufio"
	"encoding/json"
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
	"dist": true, "build": true, "target": true,
}

// Detect inspects root and its direct subdirectories (monorepos usually keep `frontend/`,
// `backend/`, `api/` one level down). Deeper manifests are ignored on purpose: they are mostly
// fixtures and examples. Unreadable or malformed manifests are skipped; detection reports what it
// could read. Languages and Frameworks are sorted and never nil.
func Detect(root string) engine.Project {
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	found := &stack{langs: map[string]bool{}, fws: map[string]bool{}}
	found.scanDir(root)
	if entries, err := os.ReadDir(root); err == nil {
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() && !strings.HasPrefix(name, ".") && !skipDirs[name] {
				found.scanDir(filepath.Join(root, name))
			}
		}
	}
	return engine.Project{Root: root, Languages: sorted(found.langs), Frameworks: sorted(found.fws)}
}

type stack struct{ langs, fws map[string]bool }

func (s *stack) scanDir(dir string) {
	if data, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil {
		s.packageJSON(data, exists(filepath.Join(dir, "tsconfig.json")))
	}
	if data, err := os.ReadFile(filepath.Join(dir, "requirements.txt")); err == nil {
		s.langs["python"] = true
		s.pythonDeps(requirementNames(string(data)))
	}
	if data, err := os.ReadFile(filepath.Join(dir, "pyproject.toml")); err == nil {
		s.langs["python"] = true
		s.pythonDeps(pyprojectNames(string(data)))
	}
	if exists(filepath.Join(dir, "go.mod")) {
		s.langs["go"] = true
	}
	if exists(filepath.Join(dir, "Dockerfile")) {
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

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func sorted(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
