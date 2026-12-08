package scanners

import (
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// lockfileEcosystem maps lockfile names osv-scanner reads to the OSV ecosystem whose database it
// will need. requirements*.txt is matched by prefix below. Plain package.json is deliberately
// absent: without a lockfile there are no versions to match, and the npm database is ~220 MB.
// A miss here is not a correctness problem, only a second osv-scanner run (see OSV.Scan).
var lockfileEcosystem = map[string]string{
	"package-lock.json":           "npm",
	"npm-shrinkwrap.json":         "npm",
	"yarn.lock":                   "npm",
	"pnpm-lock.yaml":              "npm",
	"bun.lock":                    "npm",
	"Pipfile.lock":                "PyPI",
	"poetry.lock":                 "PyPI",
	"pdm.lock":                    "PyPI",
	"uv.lock":                     "PyPI",
	"pylock.toml":                 "PyPI",
	"go.mod":                      "Go",
	"Cargo.lock":                  "crates.io",
	"Gemfile.lock":                "RubyGems",
	"gems.locked":                 "RubyGems",
	"composer.lock":               "Packagist",
	"pom.xml":                     "Maven",
	"gradle.lockfile":             "Maven",
	"buildscript-gradle.lockfile": "Maven",
	"verification-metadata.xml":   "Maven",
	"packages.lock.json":          "NuGet",
	"pubspec.lock":                "Pub",
	"mix.lock":                    "Hex",
	"renv.lock":                   "CRAN",
}

// skipDirs are never walked: dependency installs, VCS data, virtualenvs and build output hold
// thousands of files and no lockfile of the user's own.
var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, ".hg": true, ".svn": true, "vendor": true,
	".venv": true, "venv": true, "__pycache__": true, ".tox": true,
	"dist": true, "build": true, "target": true, ".next": true,
}

const (
	maxEcoDepth   = 6
	maxEcoEntries = 50000
)

// lockfileEcosystems predicts which OSV ecosystem databases a scan of root will need, sorted.
func lockfileEcosystems(root string) []string {
	found := map[string]bool{}
	entries := 0
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entry: skip it; osv-scanner reports what it cannot read
		}
		entries++
		if entries > maxEcoEntries {
			return filepath.SkipAll
		}
		if d.IsDir() {
			rel, _ := filepath.Rel(root, path)
			if path != root && (skipDirs[d.Name()] || strings.Count(rel, string(filepath.Separator)) >= maxEcoDepth) {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if eco, ok := lockfileEcosystem[name]; ok {
			found[eco] = true
		} else if strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt") {
			found["PyPI"] = true // requirements.txt, requirements-dev.txt, …
		}
		return nil
	})
	out := make([]string, 0, len(found))
	for eco := range found {
		out = append(out, eco)
	}
	sort.Strings(out)
	return out
}
