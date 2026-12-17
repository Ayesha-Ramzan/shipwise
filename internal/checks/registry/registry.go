// Package registry holds the opt-in built-in check for hallucinated or non-existent npm/PyPI
// packages (slopsquatting). It reads package.json and requirements*.txt manifests and asks the
// npm/PyPI registry whether each declared package exists.
//
// Asking a registry sends package names off the machine, so it only runs with --online. Offline
// (the default) the check is reported as not_checked, never as a pass.
package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/srcwalk"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Tool is the Finding.Tool of this check.
const Tool = "registry"

// RulePackageNotFound is reported for a declared package the registry does not know (HTTP 404).
const RulePackageNotFound = "registry/package-not-found"

const maxDrainBytes = 64 << 10

// Check is the package registry scanner. Zero-value bases mean the public npm/PyPI registries.
type Check struct {
	Client   *http.Client // nil: a 30 s client that refuses non-https redirects
	NPMBase  string       // default https://registry.npmjs.org
	PyPIBase string       // default https://pypi.org
}

// New returns the registry check.
func New() *Check { return &Check{} }

func (*Check) Name() string { return Tool }

// Applies: only when the project has at least one npm/PyPI manifest outside test folders.
func (*Check) Applies(p engine.Project) bool {
	root, err := filepath.Abs(p.Root)
	if err != nil {
		return false
	}
	manifests, _, err := collectManifests(context.Background(), root)
	return err == nil && len(manifests) > 0
}

type dependency struct {
	eco  string // "npm" or "PyPI"
	name string
	file string // slash path relative to root
	line int
}

func (d dependency) key() string { return d.eco + ":" + d.name }

func (c *Check) Scan(ctx context.Context, p engine.Project) engine.Result {
	res := engine.Result{Tool: c.Name(), Categories: []engine.Category{engine.CategoryDependency}}
	if engine.ScanOptionsFrom(ctx).Offline {
		res.Status, res.Reason = engine.StatusNotChecked, "offline mode: package registry lookup needs --online (it sends package names to the npm/PyPI registries)"
		return res
	}
	root, err := filepath.Abs(p.Root)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot resolve project root: %v", err)
		return res
	}
	manifests, notes, err := collectManifests(ctx, root)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("cannot read the project: %v", err)
		return res
	}
	if len(manifests) == 0 {
		res.Status, res.Reason = engine.StatusNotChecked, "no package.json or requirements*.txt manifest was found"
		return res
	}
	var deps []dependency
	for _, f := range manifests {
		switch {
		case filepath.Base(f.Rel) == "package.json":
			d, n := parsePackageJSON(f.Rel, f.Data)
			deps = append(deps, d...)
			notes = append(notes, n...)
		default:
			deps = append(deps, parseRequirements(f.Rel, f.Data)...)
		}
	}
	if len(deps) == 0 {
		reason := "the found manifests declare no npm/PyPI dependencies"
		if len(notes) > 0 {
			reason = "no readable dependencies: " + strings.Join(notes, "; ")
		}
		res.Status, res.Reason = engine.StatusNotChecked, reason
		return res
	}

	results := c.lookupAll(ctx, deps)
	var failures []string
	seen := map[string]bool{}
	for _, d := range deps {
		r := results[d.key()]
		if r.err != nil {
			failures = append(failures, fmt.Sprintf("%s %s: %v", d.eco, d.name, r.err))
			continue
		}
		if r.found {
			continue
		}
		loc := engine.Location{File: d.file, Line: d.line}
		if loc.Line == 0 {
			loc.Line = 1
		}
		// If the same missing package is declared twice in one manifest, keep one finding per line.
		idKey := d.key() + "|" + loc.String()
		if seen[idKey] {
			continue
		}
		seen[idKey] = true
		res.Findings = append(res.Findings, finding(Tool, RulePackageNotFound, loc,
			fmt.Sprintf("%s package %q is not in the %s registry", ecoLabel(d.eco), d.name, ecoLabel(d.eco)),
			"The package name does not exist in the registry. It is likely hallucinated or misspelled; "+
				"whoever registers that name next decides what code gets installed the next time dependencies are installed.",
			"Remove the dependency or replace it with a real package whose exact name you verified on the registry "+
				"and in the library's documentation, then regenerate the lockfile.", "CWE-1357"))
		res.Findings[len(res.Findings)-1].Subject = d.eco + ":" + d.name
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i].Location, res.Findings[j].Location
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return res.Findings[i].Title < res.Findings[j].Title
	})
	notes = append(notes, failures...)
	switch {
	case len(res.Findings) > 0:
		res.Status = engine.StatusFail
		if len(notes) > 0 {
			res.Reason = "partly not checked: " + strings.Join(notes, "; ")
		}
	case len(failures) > 0:
		res.Status = engine.StatusNotChecked
		res.Reason = "could not ask the package registry: " + strings.Join(failures, "; ")
	case ctx.Err() != nil:
		res.Status, res.Reason = engine.StatusNotChecked, "cancelled"
	default:
		res.Status = engine.StatusPass
	}
	return res
}

func ecoLabel(eco string) string {
	if eco == "npm" {
		return "npm"
	}
	return "PyPI"
}

func finding(tool, rule string, loc engine.Location, title, risk, solution, cwe string) engine.Finding {
	return engine.Finding{
		ID: fmt.Sprintf("%s|%s|%s", tool, rule, loc), Tool: tool, RuleID: rule,
		Title: title, Risk: risk, Solution: solution,
		Severity: engine.SeverityMedium, Category: engine.CategoryDependency, Location: loc,
		CWE: []string{cwe},
	}
}

// --- manifests ----------------------------------------------------------------------------------

func isManifestName(name string) bool {
	return name == "package.json" || (strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt"))
}

func manifestPathSkipped(rel string) bool {
	for _, d := range strings.Split(path.Dir(rel), "/") {
		switch d {
		case "test", "tests", "__tests__", "testdata", "e2e", "spec", "specs", "__mocks__":
			return true
		}
	}
	return false
}

func collectManifests(ctx context.Context, root string) ([]srcwalk.File, []string, error) {
	walk, err := srcwalk.CollectContext(ctx, root, isManifestName)
	if err != nil {
		return nil, walk.Notes, err
	}
	var out []srcwalk.File
	var notes []string
	for _, f := range walk.Files {
		if manifestPathSkipped(f.Rel) {
			continue
		}
		out = append(out, f)
	}
	notes = append(notes, walk.Notes...)
	return out, notes, nil
}

func parsePackageJSON(rel string, data []byte) ([]dependency, []string) {
	var pkg struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, []string{fmt.Sprintf("%s: unreadable package.json: %v", rel, err)}
	}
	lines := strings.Split(string(data), "\n")
	var out []dependency
	add := func(m map[string]string) {
		names := make([]string, 0, len(m))
		for name := range m {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			version := strings.TrimSpace(m[name])
			if name == "" || localSpec(version) {
				continue
			}
			out = append(out, dependency{eco: "npm", name: name, file: rel, line: findJSONKeyLine(lines, name)})
		}
	}
	add(pkg.Dependencies)
	add(pkg.DevDependencies)
	add(pkg.OptionalDependencies)
	return out, nil
}

func localSpec(v string) bool {
	for _, p := range []string{"file:", "workspace:", "link:", "git+", "github:", "http://", "https://", "npm:"} {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}

// findJSONKeyLine finds the first line where `"name"` is used as a key.
func findJSONKeyLine(lines []string, name string) int {
	q := strconv.Quote(name)
	for i, line := range lines {
		idx := strings.Index(line, q)
		if idx < 0 {
			continue
		}
		rest := strings.TrimSpace(line[idx+len(q):])
		if strings.HasPrefix(rest, ":") {
			return i + 1
		}
	}
	return 1
}

var pyReqName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)`)

func parseRequirements(rel string, data []byte) []dependency {
	var out []dependency
	for i, raw := range strings.Split(string(data), "\n") {
		line := raw
		if hash := strings.Index(line, "#"); hash >= 0 {
			line = line[:hash]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
			strings.HasPrefix(lower, "git+") || strings.HasPrefix(lower, "file:") ||
			strings.HasPrefix(line, ".") || strings.HasPrefix(line, "/") {
			continue
		}
		if semi := strings.Index(line, ";"); semi >= 0 {
			line = strings.TrimSpace(line[:semi])
		}
		m := pyReqName.FindString(line)
		if m == "" {
			continue
		}
		out = append(out, dependency{eco: "PyPI", name: m, file: rel, line: i + 1})
	}
	return out
}

// --- registry lookups ---------------------------------------------------------------------------

type lookupResult struct {
	found bool
	err   error
}

func (c *Check) lookupAll(ctx context.Context, deps []dependency) map[string]lookupResult {
	client := c.Client
	if client == nil {
		client = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "https" {
					return errors.New("refusing a non-https redirect")
				}
				if len(via) >= 10 {
					return errors.New("too many redirects")
				}
				return nil
			},
		}
	}
	npmBase := strings.TrimRight(c.NPMBase, "/")
	if npmBase == "" {
		npmBase = "https://registry.npmjs.org"
	}
	pypiBase := strings.TrimRight(c.PyPIBase, "/")
	if pypiBase == "" {
		pypiBase = "https://pypi.org"
	}
	unique := make([]dependency, 0, len(deps))
	seen := map[string]bool{}
	for _, d := range deps {
		if seen[d.key()] {
			continue
		}
		seen[d.key()] = true
		unique = append(unique, d)
	}
	results := make(map[string]lookupResult, len(unique))
	var mu sync.Mutex
	var wg sync.WaitGroup
	jobs := make(chan dependency)
	workers := min(8, len(unique))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for d := range jobs {
				if ctx.Err() != nil {
					mu.Lock()
					results[d.key()] = lookupResult{err: ctx.Err()}
					mu.Unlock()
					continue
				}
				found, err := lookup(ctx, client, npmBase, pypiBase, d)
				mu.Lock()
				results[d.key()] = lookupResult{found: found, err: err}
				mu.Unlock()
			}
		}()
	}
	for _, d := range unique {
		jobs <- d
	}
	close(jobs)
	wg.Wait()
	return results
}

func lookup(ctx context.Context, client *http.Client, npmBase, pypiBase string, d dependency) (bool, error) {
	var u string
	switch d.eco {
	case "npm":
		u = npmBase + "/" + url.PathEscape(d.name)
	case "PyPI":
		u = pypiBase + "/pypi/" + url.PathEscape(d.name) + "/json"
	default:
		return false, fmt.Errorf("unknown ecosystem %q", d.eco)
	}
	if !strings.HasPrefix(u, "https://") {
		return false, errors.New("registry URL is not https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	// The answer body is not needed (only existence matters); drain a little so the connection
	// can be reused, and never read an unbounded response.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
}
