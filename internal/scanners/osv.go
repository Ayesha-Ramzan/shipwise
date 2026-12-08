package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// OSV finds dependencies with known vulnerabilities, using OSV-Scanner against the OSV database.
type OSV struct {
	ensure ensureFunc
	run    runFunc
	dbDir  string // offline vulnerability database cache; "" lets osv-scanner pick its default
}

// NewOSV returns the OSV-Scanner wrapper backed by the pinned, verified binary, with its offline
// database kept under ~/.cache/shipwise/osv-db.
func NewOSV() *OSV {
	o := &OSV{ensure: defaultEnsure, run: runArgv}
	if home, err := os.UserHomeDir(); err == nil {
		o.dbDir = filepath.Join(home, ".cache", "shipwise", "osv-db")
	}
	return o
}

func (o *OSV) Name() string { return "osv-scanner" }

// Applies is always true: osv-scanner itself finds the lockfiles of every ecosystem it supports.
func (o *OSV) Applies(engine.Project) bool { return true }

// osv-scanner exit codes (docs/output.md, v2.7.1).
const (
	osvExitClean      = 0
	osvExitVulns      = 1
	osvExitNoPackages = 128
)

func (o *OSV) Scan(ctx context.Context, p engine.Project) engine.Result {
	const tool = "osv-scanner"
	root, err := absRoot(p.Root)
	if err != nil {
		return notChecked(tool, "cannot resolve project root: %v", err)
	}
	bin, err := o.ensure(ctx, tool)
	if err != nil {
		return notChecked(tool, "osv-scanner not available: %v", err)
	}
	// Offline mode: osv-scanner downloads the public vulnerability database and matches locally.
	// Without it, every package name and version of the project is sent to the osv.dev API, which
	// would break "nothing about the user's project leaves the machine unless they opt in".
	args := []string{
		"scan", "source", "-r",
		"--format", "json",
		"--offline",
		"--download-offline-databases",
		root,
	}
	var env []string
	if o.dbDir != "" {
		env = append(env, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="+o.dbDir)
	}
	stdout, stderr, code, err := o.run(ctx, command{bin: bin, args: args, env: env})
	if err != nil {
		return notChecked(tool, "osv-scanner did not finish: %v", err)
	}
	switch code {
	case osvExitClean, osvExitVulns:
	case osvExitNoPackages:
		// No supported lockfile/manifest: dependencies were not checked, which is not a pass.
		return notChecked(tool, "no supported dependency lockfile found")
	default:
		return notChecked(tool, "osv-scanner exited with code %d: %s", code, stderrTail(stderr))
	}
	findings, err := parseOSV(stdout, root)
	if err != nil {
		return notChecked(tool, "%v", err)
	}
	if code == osvExitVulns && len(findings) == 0 {
		return notChecked(tool, "osv-scanner reported vulnerabilities but none could be parsed")
	}
	return done(tool, findings, engine.CategoryDependency)
}

type osvOutput struct {
	Results *[]struct {
		Source struct {
			Path string `json:"path"`
		} `json:"source"`
		Packages []osvPackage `json:"packages"`
	} `json:"results"`
}

type osvPackage struct {
	Package struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Vulnerabilities []osvVuln `json:"vulnerabilities"`
	Groups          []struct {
		IDs         []string `json:"ids"`
		MaxSeverity string   `json:"max_severity"`
	} `json:"groups"`
}

type osvVuln struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Aliases  []string `json:"aliases"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string   `json:"severity"`
		CWEIDs   []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

func parseOSV(data []byte, root string) ([]engine.Finding, error) {
	var out osvOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("unreadable osv-scanner report: %v", err)
	}
	if out.Results == nil {
		return nil, fmt.Errorf("unreadable osv-scanner report: no results field")
	}
	var findings []engine.Finding
	for _, res := range *out.Results {
		file := relPath(root, res.Source.Path)
		for _, pkg := range res.Packages {
			findings = append(findings, osvPackageFindings(pkg, file)...)
		}
	}
	return findings, nil
}

// osvPackageFindings emits one finding per alias group: osv-scanner groups advisories that describe
// the same problem (a GHSA and a CVE, say), and one problem should be reported once.
func osvPackageFindings(pkg osvPackage, file string) []engine.Finding {
	byID := make(map[string]osvVuln, len(pkg.Vulnerabilities))
	for _, v := range pkg.Vulnerabilities {
		byID[v.ID] = v
	}
	type group struct {
		ids []string
		max string
	}
	groups := make([]group, 0, len(pkg.Groups))
	grouped := map[string]bool{}
	for _, g := range pkg.Groups {
		groups = append(groups, group{ids: g.IDs, max: g.MaxSeverity})
		for _, id := range g.IDs {
			grouped[id] = true
		}
	}
	// A vulnerability outside every group must still be reported, never dropped.
	for _, v := range pkg.Vulnerabilities {
		if !grouped[v.ID] {
			groups = append(groups, group{ids: []string{v.ID}})
		}
	}

	name, version := pkg.Package.Name, pkg.Package.Version
	var findings []engine.Finding
	for _, g := range groups {
		if len(g.ids) == 0 {
			continue
		}
		var vulns []osvVuln
		for _, id := range g.ids {
			if v, ok := byID[id]; ok {
				vulns = append(vulns, v)
			}
		}
		rule := g.ids[0]
		summary := rule
		dbSeverity := ""
		cwes := map[string]bool{}
		fixed := map[string]bool{}
		for _, v := range vulns {
			if summary == rule && v.Summary != "" {
				summary = v.Summary
			}
			if dbSeverity == "" {
				dbSeverity = v.DatabaseSpecific.Severity
			}
			for _, c := range v.DatabaseSpecific.CWEIDs {
				cwes[c] = true
			}
			for _, a := range v.Affected {
				if a.Package.Name != name {
					continue
				}
				for _, r := range a.Ranges {
					// GIT ranges hold commit hashes, which are no use as an upgrade target.
					if r.Type != "ECOSYSTEM" && r.Type != "SEMVER" {
						continue
					}
					for _, e := range r.Events {
						if f := e["fixed"]; f != "" {
							fixed[f] = true
						}
					}
				}
			}
		}
		ids := strings.Join(g.ids, ", ")
		findings = append(findings, engine.Finding{
			ID:       fmt.Sprintf("osv-scanner|%s|%s|%s@%s", rule, file, name, version),
			Tool:     "osv-scanner",
			RuleID:   rule,
			Title:    fmt.Sprintf("Vulnerable dependency %s@%s: %s", name, version, summary),
			Risk:     fmt.Sprintf("%s %s has a published vulnerability (%s); attackers can exploit it through any code path that uses this package.", name, version, ids),
			Solution: osvSolution(name, version, sortedKeys(fixed), rule),
			Severity: osvSeverity(g.max, dbSeverity),
			Category: engine.CategoryDependency,
			Location: engine.Location{File: file},
			CWE:      sortedKeys(cwes),
			OWASP:    []string{"A06:2021"},
		})
	}
	return findings
}

func osvSolution(name, version string, fixed []string, rule string) string {
	if len(fixed) == 0 {
		return fmt.Sprintf("No fixed version of %s is published yet. Replace or remove the package, or apply the mitigation in advisory %s.", name, rule)
	}
	return fmt.Sprintf("Upgrade %s from %s to a fixed version (%s), then update the lockfile and re-run the tests.", name, version, strings.Join(fixed, ", "))
}

// osvSeverity maps the group's CVSS base score to a Severity (CVSS v3 bands). Without a score it
// falls back to the advisory's own label; with neither it is medium, never info, so a missing
// score cannot hide a vulnerability.
func osvSeverity(maxScore, dbLabel string) engine.Severity {
	if s, err := strconv.ParseFloat(maxScore, 64); err == nil && s > 0 {
		switch {
		case s >= 9.0:
			return engine.SeverityCritical
		case s >= 7.0:
			return engine.SeverityHigh
		case s >= 4.0:
			return engine.SeverityMedium
		default:
			return engine.SeverityLow
		}
	}
	if dbLabel != "" {
		return engine.ParseSeverity(dbLabel)
	}
	return engine.SeverityMedium
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
