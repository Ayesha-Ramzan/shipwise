package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/toolchain"
)

// OSV finds dependencies with known vulnerabilities, using OSV-Scanner against the OSV database.
type OSV struct {
	ensure ensureFunc
	run    runFunc
	db     vulnDB    // offline databases, refreshed by Shipwise (nil = unavailable)
	dbDir  string    // passed to osv-scanner as OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY
	warn   io.Writer // stderr: database refresh warnings
}

// vulnDB is the part of toolchain.VulnDB the wrapper needs; tests substitute a fake.
type vulnDB interface {
	Ensure(ctx context.Context, ecosystem string) error
}

// NewOSV returns the OSV-Scanner wrapper backed by the pinned, verified binary, with offline
// databases kept under ~/.cache/shipwise/osv-db and refreshed at most once a day.
func NewOSV() *OSV {
	o := &OSV{ensure: defaultEnsure, run: runArgv, warn: os.Stderr}
	if db, err := toolchain.DefaultVulnDB(); err == nil {
		o.db, o.dbDir = db, db.Dir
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
	if o.db == nil || o.dbDir == "" {
		return notChecked(tool, "no location for the offline vulnerability database (home directory unknown)")
	}
	// Fetch the databases for the ecosystems the project's lockfiles name, before osv-scanner runs.
	if missing := o.ensureDBs(ctx, lockfileEcosystems(root)); len(missing) > 0 {
		return notChecked(tool, "%s", strings.Join(missing, "; "))
	}
	// --offline: osv-scanner matches against the local databases and makes no network request.
	// Without it, every package name and version of the project is sent to the osv.dev API, which
	// would break "nothing about the user's project leaves the machine unless they opt in".
	args := []string{
		"scan", "source", "-r",
		"--format", "json",
		"--offline",
		root,
	}
	env := []string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=" + o.dbDir}
	stdout, stderr, code, err := o.run(ctx, command{bin: bin, args: args, env: env})
	if err != nil {
		return notChecked(tool, "osv-scanner did not finish: %v", err)
	}
	// A lockfile we did not predict (e.g. deep in the tree) needs a database we did not fetch.
	// osv-scanner only logs that and may still exit cleanly, which would silently skip those
	// packages, so fetch what it named and run once more.
	if need := missingDBs(stderr); len(need) > 0 {
		if missing := o.ensureDBs(ctx, need); len(missing) > 0 {
			return notChecked(tool, "%s", strings.Join(missing, "; "))
		}
		stdout, stderr, code, err = o.run(ctx, command{bin: bin, args: args, env: env})
		if err != nil {
			return notChecked(tool, "osv-scanner did not finish: %v", err)
		}
		if need := missingDBs(stderr); len(need) > 0 {
			return notChecked(tool, "no vulnerability database could be loaded for %s", strings.Join(need, ", "))
		}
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

// ensureDBs makes each ecosystem's database available. A refresh failure with an older copy on
// disk is a warning (the scan still runs, on older data); no copy at all is returned as a reason.
func (o *OSV) ensureDBs(ctx context.Context, ecosystems []string) []string {
	var missing []string
	for _, eco := range ecosystems {
		err := o.db.Ensure(ctx, eco)
		switch {
		case err == nil:
		case errors.Is(err, toolchain.ErrVulnDBStale):
			if o.warn != nil {
				fmt.Fprintf(o.warn, "shipwise: warning: %v\n", err)
			}
		default:
			missing = append(missing, err.Error())
		}
	}
	return missing
}

// osv-scalibr logs "could not load db for <ecosystem> ecosystem: …" when a database is absent.
var missingDBPattern = regexp.MustCompile(`could not load db for (\S+) ecosystem`)

func missingDBs(stderr []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range missingDBPattern.FindAllSubmatch(stderr, -1) {
		if eco := string(m[1]); !seen[eco] {
			seen[eco] = true
			out = append(out, eco)
		}
	}
	return out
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

// osvAdvisory is one alias group (a GHSA, its CVE and PYSEC are the same problem) for one package.
type osvAdvisory struct {
	id       string   // the group's first id, used as the advisory's name
	ids      []string // every id in the group, e.g. GHSA + PYSEC
	summary  string
	severity engine.Severity
	score    float64 // CVSS base score from osv-scanner's group; 0 if unknown
	advisoryRanges
}

// osvPackageFindings emits ONE finding per vulnerable package version: the action a user takes is
// "upgrade this package", so five lodash advisories are one item with one target version, not five
// items with five different "fixed" versions.
func osvPackageFindings(pkg osvPackage, file string) []engine.Finding {
	advisories := osvAdvisories(pkg)
	if len(advisories) == 0 {
		return nil
	}
	name, version := pkg.Package.Name, pkg.Package.Version

	sev := engine.SeverityInfo
	cwes := map[string]bool{}
	for _, v := range pkg.Vulnerabilities {
		for _, c := range v.DatabaseSpecific.CWEIDs {
			cwes[c] = true
		}
	}
	sort.SliceStable(advisories, func(i, j int) bool {
		ai, aj := advisories[i], advisories[j]
		if ai.severity != aj.severity {
			return ai.severity > aj.severity
		}
		if ai.score != aj.score {
			return ai.score > aj.score
		}
		return ai.id < aj.id
	})
	var lines []string
	ranges := make([]advisoryRanges, 0, len(advisories))
	for _, a := range advisories {
		if a.severity > sev {
			sev = a.severity
		}
		lines = append(lines, fmt.Sprintf("%s (%s): %s", strings.Join(a.ids, " / "), a.severity, a.summary))
		ranges = append(ranges, a.advisoryRanges)
	}
	target, unfixed := lowestFix(version, ranges)

	title := fmt.Sprintf("%s@%s: %d known vulnerabilities", name, version, len(advisories))
	if len(advisories) == 1 {
		title = fmt.Sprintf("%s@%s: known vulnerability: %s", name, version, advisories[0].summary)
	}
	return []engine.Finding{{
		ID:       fmt.Sprintf("osv-scanner|%s|%s@%s", file, name, version),
		Tool:     "osv-scanner",
		RuleID:   name + "@" + version,
		Title:    title,
		Risk:     fmt.Sprintf("Published vulnerabilities in %s %s, exploitable through any code path that uses the package: %s.", name, version, strings.Join(lines, "; ")),
		Solution: osvSolution(name, version, target, unfixed, len(advisories)),
		Severity: sev,
		Category: engine.CategoryDependency,
		Location: engine.Location{File: file},
		CWE:      sortedKeys(cwes),
		OWASP:    []string{"A06:2021"},
	}}
}

// osvAdvisories turns osv-scanner's alias groups into advisories with their ranges for this
// package. A vulnerability outside every group is still reported as its own advisory.
func osvAdvisories(pkg osvPackage) []osvAdvisory {
	byID := make(map[string]osvVuln, len(pkg.Vulnerabilities))
	for _, v := range pkg.Vulnerabilities {
		byID[v.ID] = v
	}
	type group struct {
		ids []string
		max string
	}
	var groups []group
	grouped := map[string]bool{}
	for _, g := range pkg.Groups {
		if len(g.IDs) == 0 {
			continue
		}
		groups = append(groups, group{ids: g.IDs, max: g.MaxSeverity})
		for _, id := range g.IDs {
			grouped[id] = true
		}
	}
	for _, v := range pkg.Vulnerabilities {
		if !grouped[v.ID] {
			groups = append(groups, group{ids: []string{v.ID}})
		}
	}

	var out []osvAdvisory
	for _, g := range groups {
		a := osvAdvisory{id: g.ids[0], ids: g.ids, summary: g.ids[0]}
		a.advisoryRanges.id = g.ids[0]
		dbSeverity := ""
		for _, id := range g.ids {
			v, ok := byID[id]
			if !ok {
				continue
			}
			if a.summary == a.id && v.Summary != "" {
				a.summary = v.Summary
			}
			if dbSeverity == "" {
				dbSeverity = v.DatabaseSpecific.Severity
			}
			for _, af := range v.Affected {
				// Advisories also list sibling packages (lodash-es, lodash.template) with their
				// own fixes; only the scanned package's ranges count. PyPI names are
				// case-insensitive, so compare that way.
				if !strings.EqualFold(af.Package.Name, pkg.Package.Name) {
					continue
				}
				for _, r := range af.Ranges {
					// GIT ranges hold commit hashes, which are no use as an upgrade target.
					if r.Type == "ECOSYSTEM" || r.Type == "SEMVER" {
						a.ranges = append(a.ranges, osvRange(r.Events))
					}
				}
			}
		}
		a.severity = osvSeverity(g.max, dbSeverity)
		a.score, _ = strconv.ParseFloat(g.max, 64)
		out = append(out, a)
	}
	return out
}

func osvSolution(name, version, target string, unfixed []string, total int) string {
	switch {
	case target != "" && len(unfixed) == 0:
		what := "all of them"
		if total == 1 {
			what = "it"
		}
		return fmt.Sprintf("Upgrade %s from %s to %s (the lowest version that fixes %s), then update the lockfile and re-run the tests.", name, version, target, what)
	case target != "":
		return fmt.Sprintf("Upgrade %s from %s to %s to fix %d of %d; no fixed version is published for %s, so also replace or remove the package or apply those advisories' mitigations.",
			name, version, target, total-len(unfixed), total, strings.Join(unfixed, ", "))
	default:
		return fmt.Sprintf("No single published version of %s fixes %s. Replace or remove the package, or apply the advisories' mitigations.", name, strings.Join(unfixed, ", "))
	}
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
