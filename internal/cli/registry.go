package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/guard"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

// RegistryDeps are the parts of `shipwise registry` that touch the machine or the clock.
type RegistryDeps struct {
	Guard GuardDeps
	Now   func() time.Time
}

// DefaultRegistryDeps are the real ones.
func DefaultRegistryDeps() RegistryDeps {
	return RegistryDeps{Guard: DefaultGuardDeps(), Now: time.Now}
}

const (
	registryStateFile = "state.json" // remembers since when a package has been held
	registryIndexName = "index.json"
	registryPageFile  = "index.html"
)

// registryEntry is one scanned package in the public index.
type registryEntry struct {
	Package    string         `json:"package"`
	Grade      string         `json:"grade,omitempty"`
	Score      report.Tally   `json:"score"`
	Severities map[string]int `json:"severities,omitempty"`
	Withheld   bool           `json:"withheld"`
	FirstSeen  string         `json:"first_seen,omitempty"` // first day the entry was held
	Status     string         `json:"status"`               // scanned or not_checked
	Reason     string         `json:"reason,omitempty"`
}

// registryIndex is the machine-readable page.
type registryIndex struct {
	SchemaVersion int             `json:"schema_version"`
	GeneratedAt   string          `json:"generated_at"`
	HoldDays      int             `json:"hold_days"`
	Entries       []registryEntry `json:"entries"`
}

// registryInput is one line of the package list.
type registryInput struct {
	Package string `json:"package"` // npm:name@version, pypi:name==version or a local folder
}

type registryHold map[string]string // package -> first day held (YYYY-MM-DD)

// Registry implements `shipwise registry build`: scan the listed packages with the Guard checks
// and write a static page. A package with a critical finding is withheld from the page (grade and
// details) for a hold period, so the maintainer hears about it first; the plan owns that policy.
func Registry(ctx context.Context, args []string, deps RegistryDeps, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "build" {
		fmt.Fprintln(stderr, "Usage: shipwise registry build --list <packages.json> --out <dir> [--online] [--hold-days 30] [--timeout 2m]")
		return ExitUsage
	}
	fs := flag.NewFlagSet("registry build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	list := fs.String("list", "", "JSON list of entries to scan (required)")
	out := fs.String("out", "registry-site", "output folder for index.json, index.html and state.json")
	online := fs.Bool("online", false, "allow package source downloads (sends package names only)")
	holdDays := fs.Int("hold-days", 30, "days a critical finding stays off the page before disclosure")
	timeout := fs.Duration("timeout", engine.DefaultTimeout, "per-package check time limit")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	if fs.NArg() > 0 || *list == "" {
		fmt.Fprintln(stderr, "shipwise registry: only --list is required, and no positional arguments are accepted")
		return ExitUsage
	}
	if *holdDays < 0 || *timeout <= 0 {
		fmt.Fprintln(stderr, "shipwise registry: --hold-days must not be negative and --timeout must be positive")
		return ExitUsage
	}
	body, err := os.ReadFile(*list)
	if err != nil {
		fmt.Fprintf(stderr, "shipwise registry: %v\n", err)
		return ExitUsage
	}
	var inputs []registryInput
	if err := json.Unmarshal(body, &inputs); err != nil {
		fmt.Fprintf(stderr, "shipwise registry: %s: %v\n", *list, err)
		return ExitUsage
	}
	if len(inputs) == 0 {
		fmt.Fprintln(stderr, "shipwise registry: the list is empty")
		return ExitUsage
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintf(stderr, "shipwise registry: %v\n", err)
		return ExitUsage
	}
	hold := readHold(filepath.Join(*out, registryStateFile))
	now := deps.Now().UTC()
	today := now.Format("2006-01-02")
	index := registryIndex{SchemaVersion: 1, GeneratedAt: today, HoldDays: *holdDays}
	published, withheld, unchecked := 0, 0, 0
	for _, in := range inputs {
		if in.Package == "" {
			continue
		}
		entry := registryEntry{Package: in.Package, Status: "scanned"}
		results, scanErr := scanRegistryTarget(ctx, in.Package, deps.Guard, *online, *timeout)
		if scanErr != nil {
			entry.Status, entry.Reason = "not_checked", scanErr.Error()
			unchecked++
			index.Entries = append(index.Entries, entry)
			continue
		}
		server := report.GradeGuardServer(in.Package, "", results)
		entry.Score = server.Score
		entry.Severities = severities(results)
		if entry.Severities["critical"] > 0 {
			first, ok := hold[in.Package]
			if !ok {
				first = today
				hold[in.Package] = first
			}
			entry.FirstSeen = first
			// Held: no grade and no counts, so the page says nothing about the problem yet.
			entry.Withheld = daysBetween(first, today) < *holdDays
		} else {
			delete(hold, in.Package)
		}
		if !entry.Withheld {
			entry.Grade = server.Grade
		} else {
			// Nothing about the problem is published while it is held, not even counts.
			entry.Score = report.Tally{}
			entry.Severities = nil
		}
		if entry.Withheld {
			withheld++
		} else {
			published++
		}
		index.Entries = append(index.Entries, entry)
	}
	if err := writeRegistry(*out, index, hold); err != nil {
		fmt.Fprintf(stderr, "shipwise registry: %v\n", err)
		return ExitUsage
	}
	fmt.Fprintf(stdout, "Registry: %d package(s) - %d published, %d withheld (%d-day hold), %d not checked\nWrote %s\n",
		len(index.Entries), published, withheld, *holdDays, unchecked, filepath.Join(*out, registryPageFile))
	return ExitOK
}

// scanRegistryTarget runs the Guard folder checks over a package's source (downloaded into a
// temporary folder, never executed) or a local folder.
func scanRegistryTarget(ctx context.Context, spec string, deps GuardDeps, online bool, timeout time.Duration) ([]engine.Result, error) {
	dir := spec
	if packageTarget(spec) {
		if !online {
			return nil, errors.New("a package target needs --online to download its source")
		}
		temp, err := os.MkdirTemp("", "shipwise-registry-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(temp)
		inspect := deps.InspectArchive
		if inspect == nil {
			inspect = guard.InspectArchive
		}
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := inspect(cctx, spec, temp); err != nil {
			return nil, err
		}
		dir = temp
	} else {
		abs, err := filepath.Abs(spec)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(abs)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%s is not a folder", spec)
		}
		dir = abs
	}
	ctx = engine.WithScanOptions(ctx, engine.ScanOptions{Offline: !online})
	g := &guardRun{ctx: ctx, deps: deps, timeout: timeout, seen: map[string]bool{}}
	g.addFolder(dir, "")
	g.checkFolders()
	return g.results, nil
}

func severities(results []engine.Result) map[string]int {
	out := map[string]int{}
	for _, r := range results {
		for _, f := range r.Findings {
			out[f.Severity.String()]++
		}
	}
	return out
}

func daysBetween(from, to string) int {
	a, errA := time.Parse("2006-01-02", from)
	b, errB := time.Parse("2006-01-02", to)
	if errA != nil || errB != nil {
		return 0 // an unreadable date restarts the hold, the safe direction
	}
	return int(b.Sub(a).Hours() / 24)
}

func readHold(p string) registryHold {
	hold := registryHold{}
	body, err := os.ReadFile(p)
	if err != nil {
		return hold
	}
	_ = json.Unmarshal(body, &hold)
	return hold
}

// writeRegistry writes state.json, index.json and index.html (temp file + rename).
func writeRegistry(dir string, index registryIndex, hold registryHold) error {
	stateBody, err := json.MarshalIndent(hold, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, registryStateFile), append(stateBody, '\n')); err != nil {
		return err
	}
	indexBody, err := json.MarshalIndent(index, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, registryIndexName), append(indexBody, '\n')); err != nil {
		return err
	}
	var page strings.Builder
	if err := registryTmpl.Execute(&page, index); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, registryPageFile), []byte(page.String()))
}

func writeFileAtomic(p string, body []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(p), ".shipwise-registry-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err := temp.Write(body); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), p)
}

// registryTmpl is self-contained: inline style, no script, no external request. html/template
// escapes every field, because package names come from an input file.
var registryTmpl = template.Must(template.New("registry").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Shipwise Guard registry</title>
<style>
body{margin:0 auto;max-width:60rem;padding:1.5rem;font:16px/1.5 system-ui,sans-serif}
h1{font-size:1.5rem}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.4rem .8rem .4rem 0;border-bottom:1px solid #d1d9e0}
th{font-weight:600}.muted{color:#59636e}.grade{font-weight:700;font-variant-numeric:tabular-nums}
</style>
</head>
<body>
<h1>Shipwise Guard registry</h1>
<p class="muted">Generated {{.GeneratedAt}}. Grades come from the Shipwise Guard checks that ran; a check that did not run is not a pass. A package with a critical finding is held off this page for {{.HoldDays}} days so its maintainer hears first.</p>
<table>
<thead><tr><th>Package</th><th>Grade</th><th>Known checks</th><th>Status</th></tr></thead>
<tbody>
{{range .Entries}}<tr>
<td>{{.Package}}</td>
<td class="grade">{{if .Withheld}}held{{else}}{{or .Grade "not graded"}}{{end}}</td>
<td>{{if .Withheld}}held since {{.FirstSeen}}{{else if .Score.Total}}{{.Score.Pass}} of {{.Score.Total}} pass{{else}}none ran{{end}}</td>
<td>{{if .Withheld}}critical finding under review{{else if eq .Status "not_checked"}}not checked: {{.Reason}}{{else}}published{{end}}</td>
</tr>
{{end}}</tbody>
</table>
<p class="muted">No claim of safety: a grade means how many of the checks Shipwise knows about passed. Details: index.json.</p>
</body>
</html>
`))
