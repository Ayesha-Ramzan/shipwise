package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	var warnings []string
	if missing := o.ensureDBs(ctx, lockfileEcosystems(root), &warnings); len(missing) > 0 {
		return notChecked(tool, "%s", strings.Join(missing, "; "))
	}
	// Fast path: give osv-scanner databases that hold only the advisories for this project's
	// packages. If it cannot be prepared, scan with the full databases: slower, same result.
	dbDir := o.dbDir
	if tmp, err := os.MkdirTemp("", "shipwise-osv-*"); err == nil {
		defer os.RemoveAll(tmp)
		if filtered, ok := o.filteredDB(ctx, bin, root, tmp, &warnings); ok {
			dbDir = filtered
		}
	}
	stdout, stderr, code, err := o.osv(ctx, bin, root, dbDir)
	if err != nil {
		return notChecked(tool, "osv-scanner did not finish: %v", err)
	}
	// A lockfile we did not predict (e.g. deep in the tree) needs a database we did not fetch.
	// osv-scanner only logs that and may still exit cleanly, which would silently skip those
	// packages, so fetch what it named and run once more against the full databases.
	if need := missingDBs(stderr); len(need) > 0 {
		if missing := o.ensureDBs(ctx, need, &warnings); len(missing) > 0 {
			return notChecked(tool, "%s", strings.Join(missing, "; "))
		}
		dbDir = o.dbDir
		stdout, stderr, code, err = o.osv(ctx, bin, root, dbDir)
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
	findings, err := parseOSV(stdout, root, o.advisoryDB(dbDir))
	if err != nil {
		return notChecked(tool, "%v", err)
	}
	if code == osvExitVulns && len(findings) == 0 {
		return notChecked(tool, "osv-scanner reported vulnerabilities but none could be parsed")
	}
	r := done(tool, findings, engine.CategoryDependency)
	r.Reason = strings.Join(warnings, "; ")
	return r
}

// osv runs osv-scanner --offline against the databases in dbDir. --offline means it matches
// locally and makes no network request; without it, every package name and version of the
// project is sent to the osv.dev API, which would break "nothing about the user's project leaves
// the machine unless they opt in".
func (o *OSV) osv(ctx context.Context, bin, root, dbDir string, extra ...string) ([]byte, []byte, int, error) {
	args := []string{"scan", "source", "-r", "--format", "json", "--offline"}
	args = append(args, extra...)
	args = append(args, root)
	env := []string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=" + dbDir}
	return o.run(ctx, command{bin: bin, args: args, env: env})
}

// advisoryDB returns the database to check upgrade targets against, or nil (then no Remedy).
func (o *OSV) advisoryDB(dbDir string) advisoryDB {
	if _, ok := o.db.(*toolchain.VulnDB); ok && dbDir != o.dbDir {
		// The filtered archive contains every advisory for the listed packages, including
		// advisories that affect only newer versions. Use it for upgrade checks as well.
		return &toolchain.VulnDB{Dir: dbDir}
	}
	if a, ok := o.db.(advisoryDB); ok {
		return a
	}
	return nil
}

// filterDB is implemented by toolchain.VulnDB.
type filterDB interface {
	WriteFiltered(ecosystem string, names []string, dst string) error
}

// maxListRounds bounds the package-listing passes: each round adds an empty database for an
// ecosystem osv-scanner asked for; real projects use a handful.
const maxListRounds = 8

// filteredDB prepares the fast path. osv-scanner's matcher loads, for each ecosystem, exactly the
// advisories whose affected package name equals one of the project's package names, but it
// decodes the whole database to find them (~45 s for npm). Here:
//  1. osv-scanner lists the project's packages (--all-packages) against EMPTY databases: fast;
//  2. Shipwise writes per-ecosystem zips with only the advisories for those names (by index);
//  3. the real scan runs against them and gets the same matches.
//
// Any doubt returns ok=false and the caller uses the full databases.
func (o *OSV) filteredDB(ctx context.Context, bin, root, tmp string, warnings *[]string) (string, bool) {
	f, ok := o.db.(filterDB)
	if !ok {
		return "", false
	}
	empty := filepath.Join(tmp, "empty")
	var stdout []byte
	have := map[string]bool{}
	for round := 0; ; round++ {
		out, stderr, code, err := o.osv(ctx, bin, root, empty, "--all-packages")
		if err != nil {
			return "", false
		}
		// A missing database makes osv-scanner exit 127 (general error), so look for that first.
		need := missingDBs(stderr)
		if len(need) == 0 {
			if code != osvExitClean && code != osvExitVulns {
				return "", false // includes 128 "no packages": the full run reports that properly
			}
			stdout = out
			break
		}
		if round == maxListRounds {
			return "", false
		}
		for _, eco := range need {
			if have[eco] || toolchain.WriteEmpty(filepath.Join(empty, "osv-scalibr", eco, "all.zip")) != nil {
				return "", false
			}
			have[eco] = true
		}
	}
	pkgs, ok := packagesByEcosystem(stdout)
	if !ok {
		return "", false
	}
	ecos := make([]string, 0, len(pkgs))
	for eco := range pkgs {
		ecos = append(ecos, eco)
	}
	sort.Strings(ecos)
	if missing := o.ensureDBs(ctx, ecos, warnings); len(missing) > 0 {
		return "", false // the full run hits the same gap and reports not_checked
	}
	filtered := filepath.Join(tmp, "filtered")
	for _, eco := range ecos {
		if f.WriteFiltered(eco, pkgs[eco], filepath.Join(filtered, "osv-scalibr", eco, "all.zip")) != nil {
			return "", false
		}
	}
	return filtered, true
}

// packagesByEcosystem reads osv-scanner's --all-packages output. Each name is added with its
// lowercase and PEP 503-normalised forms: extra advisories in the filtered zip are harmless
// (osv-scanner still matches exactly), a missing one would be a silent false negative.
// GIT and ecosystem-less packages are matched by repository URL, not name, so they disable
// the fast path (ok=false).
func packagesByEcosystem(stdout []byte) (map[string][]string, bool) {
	var out struct {
		Results *[]struct {
			Packages []struct {
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
			} `json:"packages"`
		} `json:"results"`
	}
	if json.Unmarshal(stdout, &out) != nil || out.Results == nil {
		return nil, false
	}
	sets := map[string]map[string]bool{}
	for _, r := range *out.Results {
		for _, p := range r.Packages {
			eco, _, _ := strings.Cut(p.Package.Ecosystem, ":") // "Debian:12" → "Debian"
			if eco == "" || eco == "GIT" || p.Package.Name == "" {
				return nil, false
			}
			if sets[eco] == nil {
				sets[eco] = map[string]bool{}
			}
			for _, n := range nameVariants(p.Package.Name) {
				sets[eco][n] = true
			}
		}
	}
	res := make(map[string][]string, len(sets))
	for eco, set := range sets {
		res[eco] = sortedKeys(set)
	}
	return res, true
}

var pep503 = regexp.MustCompile(`[-_.]+`)

func nameVariants(n string) []string {
	lower := strings.ToLower(n)
	return []string{n, lower, pep503.ReplaceAllString(lower, "-"), pep503.ReplaceAllString(lower, "_")}
}

// ensureDBs makes each ecosystem's database available. A refresh failure with an older copy on
// disk is a warning (the scan still runs, on older data); no copy at all is returned as a reason.
func (o *OSV) ensureDBs(ctx context.Context, ecosystems []string, warnings *[]string) []string {
	var missing []string
	for _, eco := range ecosystems {
		err := o.db.Ensure(ctx, eco)
		switch {
		case err == nil:
		case errors.Is(err, toolchain.ErrVulnDBStale):
			if !slices.Contains(*warnings, err.Error()) {
				*warnings = append(*warnings, err.Error())
				if o.warn != nil {
					fmt.Fprintf(o.warn, "shipwise: warning: %v\n", err)
				}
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
	ID               string        `json:"id"`
	Summary          string        `json:"summary"`
	Aliases          []string      `json:"aliases"`
	Affected         []osvAffected `json:"affected"`
	DatabaseSpecific struct {
		Severity string   `json:"severity"`
		CWEIDs   []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

// osvAffected is one affected package of an advisory.
type osvAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
	Versions []string `json:"versions"`
}

// versionRanges is the package's affected versions as ranges: ECOSYSTEM/SEMVER ranges plus the
// explicit version list (GHSA-f23m lists 4.17.23 there as well as in its range). GIT ranges hold
// commit hashes, which are no use for version comparison.
func (af osvAffected) versionRanges() []osvRange {
	var out []osvRange
	for _, r := range af.Ranges {
		if r.Type == "ECOSYSTEM" || r.Type == "SEMVER" {
			out = append(out, osvRange(r.Events))
		}
	}
	return append(out, exactVersions(af.Versions)...)
}

// advisoryDB reads every advisory for a package from the local databases (toolchain.VulnDB).
type advisoryDB interface {
	Advisories(ecosystem string, names []string) ([][]byte, error)
}

// packageAdvisories returns every non-withdrawn advisory the database holds for name in
// ecosystem, with the ranges for that package only. An error means the answer may be
// incomplete; the caller then sets no Remedy.
func packageAdvisories(db advisoryDB, ecosystem, name string) ([]advisoryRanges, error) {
	raw, err := db.Advisories(ecosystem, nameVariants(name))
	if err != nil {
		return nil, err
	}
	var out []advisoryRanges
	for _, b := range raw {
		var v struct {
			ID        string        `json:"id"`
			Withdrawn string        `json:"withdrawn"`
			Affected  []osvAffected `json:"affected"`
		}
		if err := json.Unmarshal(b, &v); err != nil {
			return nil, fmt.Errorf("unreadable advisory in the %s database: %v", ecosystem, err)
		}
		if v.Withdrawn != "" {
			continue
		}
		a := advisoryRanges{id: v.ID}
		for _, af := range v.Affected {
			if samePackage(ecosystem, name, af) {
				a.ranges = append(a.ranges, af.versionRanges()...)
			}
		}
		if len(a.ranges) > 0 {
			out = append(out, a)
		}
	}
	return out, nil
}

// samePackage compares as osv-scanner matches: PyPI names case- and separator-insensitive
// (PEP 503), other ecosystems by exact name. An ecosystem suffix ("Debian:12") is a different
// distribution, not this package.
func samePackage(ecosystem, name string, af osvAffected) bool {
	if af.Package.Ecosystem != ecosystem {
		return false
	}
	if ecosystem == "PyPI" {
		norm := func(s string) string { return pep503.ReplaceAllString(strings.ToLower(s), "-") }
		return norm(af.Package.Name) == norm(name)
	}
	return af.Package.Name == name
}

// parseOSV turns osv-scanner's report into findings. db, when set, is used to check every
// upgrade target against all advisories for the package; without it no finding gets a Remedy,
// because an unchecked target may itself be vulnerable.
func parseOSV(data []byte, root string, db advisoryDB) ([]engine.Finding, error) {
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
			findings = append(findings, osvPackageFindings(pkg, file, db)...)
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
func osvPackageFindings(pkg osvPackage, file string, db advisoryDB) []engine.Finding {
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
	findings := []engine.Finding{{
		ID:       fmt.Sprintf("osv-scanner|%s|%s@%s", file, name, version),
		Tool:     "osv-scanner",
		RuleID:   name + "@" + version,
		Title:    title,
		Risk:     fmt.Sprintf("Published vulnerabilities in %s %s, exploitable through any code path that uses the package: %s.", name, version, strings.Join(lines, "; ")),
		Severity: sev,
		Category: engine.CategoryDependency,
		Location: engine.Location{File: file},
		CWE:      sortedKeys(cwes),
		OWASP:    []string{"A06:2021"},
	}}
	f := &findings[0]
	f.Solution = osvSolution(name, version, target, unfixed, len(advisories))
	f.Remedy = osvRemedy(pkg.Package.Ecosystem, name, version, target, unfixed)
	if f.Remedy != nil {
		f.Solution, f.Remedy = checkTarget(db, f.Remedy, ranges, f.Solution)
	}
	return findings
}

// checkTarget re-checks an upgrade target against EVERY advisory the database holds for the
// package. lowestFix only sees the advisories that affect the scanned version, so its target can
// carry a newer hole (#37: lodash 4.17.15 → 4.18.0, hit by GHSA-f23m). The Remedy then moves to
// the lowest version no known advisory affects, or is dropped when there is none or the database
// cannot answer: `shipwise fix` must never be pointed at a version known to be vulnerable.
func checkTarget(db advisoryDB, r *engine.Remedy, reported []advisoryRanges, solution string) (string, *engine.Remedy) {
	if db == nil {
		return solution, nil
	}
	all, err := packageAdvisories(db, r.Ecosystem, r.Package)
	if err != nil {
		return solution, nil
	}
	// The reported advisories come from the same database; adding them guards against a
	// filtered or lagging copy that lacks one.
	all = append(all, reported...)
	clean := lowestClean(r.From, all)
	if clean == "" {
		return fmt.Sprintf("%s Every newer version of %s named in the vulnerability database, %s included, is affected by a known advisory, so no upgrade is known to be clean: also replace or remove the package, or apply the advisories' mitigations.",
			solution, r.Package, r.To), nil
	}
	if clean != r.To {
		solution = fmt.Sprintf("Upgrade %s from %s to %s, the lowest version that no known advisory affects (%s fixes these but is itself affected by %s), then update the lockfile and re-run the tests.",
			r.Package, r.From, clean, r.To, strings.Join(affectingIDs(r.To, all), ", "))
	}
	out := *r
	out.To = clean
	return solution, &out
}

// osvRemedy is the machine-readable fix for `shipwise fix` (decision #22): set only when one
// published version fixes every grouped advisory. With an unfixed advisory, no fixed version at
// all, or no ecosystem from osv-scanner, an upgrade is not a complete, deterministic fix, so the
// finding has no Remedy and the Solution text stays advice for a human.
func osvRemedy(ecosystem, name, version, target string, unfixed []string) *engine.Remedy {
	if target == "" || len(unfixed) > 0 || ecosystem == "" {
		return nil
	}
	return &engine.Remedy{Kind: engine.RemedyUpgrade, Ecosystem: ecosystem, Package: name, From: version, To: target}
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
				a.ranges = append(a.ranges, af.versionRanges()...)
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
