package scanners

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	tailwind3Spec      = regexp.MustCompile(`^[~^]?3(?:\.[0-9]+){0,2}$`)
	tailwind3Directive = regexp.MustCompile(`^\s*@tailwind\s+(base|components|utilities|variants)\s*;\s*$`)
)

func filterTailwind3Diagnostics(root string, diags []biomeDiagnostic) []biomeDiagnostic {
	isTailwindDiagnostic := func(d biomeDiagnostic) bool {
		return d.Category == "lint/suspicious/noUnknownAtRules" &&
			strings.TrimSpace(d.Message) == "Unexpected unknown at-rule: tailwind"
	}
	if !slices.ContainsFunc(diags, isTailwindDiagnostic) {
		return diags
	}
	work, err := os.OpenRoot(root)
	if err != nil {
		return diags
	}
	defer work.Close()
	return slices.DeleteFunc(slices.Clone(diags), func(d biomeDiagnostic) bool {
		if !isTailwindDiagnostic(d) {
			return false
		}
		file := filepath.FromSlash(relPath(root, d.Location.Path))
		if !filepath.IsLocal(file) || filepath.Ext(file) != ".css" || d.Location.Start.Line < 1 ||
			!inTailwind3Package(work, filepath.Dir(file)) {
			return false
		}
		css, err := readBiomeInput(work, file)
		if err != nil {
			return false
		}
		n := 0
		for line := range strings.SplitSeq(string(css), "\n") {
			n++
			if n == d.Location.Start.Line {
				return tailwind3Directive.MatchString(line)
			}
		}
		return false
	})
}

func inTailwind3Package(root *os.Root, dir string) bool {
	for {
		body, err := readBiomeInput(root, filepath.Join(dir, "package.json"))
		if err == nil {
			var manifest struct {
				Dependencies    map[string]string `json:"dependencies"`
				DevDependencies map[string]string `json:"devDependencies"`
			}
			if json.Unmarshal(body, &manifest) != nil {
				return false
			}
			for _, deps := range []map[string]string{manifest.Dependencies, manifest.DevDependencies} {
				if version, exists := deps["tailwindcss"]; exists {
					return tailwind3Spec.MatchString(strings.TrimSpace(version))
				}
			}
		}
		if dir == "." {
			return false
		}
		dir = filepath.Dir(dir)
	}
}

func readBiomeInput(root *os.Root, name string) ([]byte, error) {
	const limit = 1 << 20
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, os.ErrInvalid
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if len(b) > limit {
		return nil, os.ErrInvalid
	}
	return b, err
}
