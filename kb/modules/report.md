---
type: module
owner: report
updated: 2026-12-09
---

# Module: report

## Code map
- `internal/report/report.go` — view model `Report` (also the JSON document), `Build`, `Options`, `SchemaVersion`, `ScoreLabel`.
- `internal/report/terminal.go` — `Terminal`: header, score (optional Before → After columns), findings by severity, not checked, checks line; ANSI colors only when `Options.Color`.
- `internal/report/json.go` — `JSON`: indented, HTML escaping off.
- `internal/report/report_test.go` — golden tests (`testdata/*.txt|*.json`, regenerate with `go test ./internal/report -update`), wording rule, colors, JSON schema.
- CLI wiring lives in `internal/cli/scan.go` (core-owned; `--format`, `--output`, TTY/`NO_COLOR` check).

## Public interfaces
```go
report.Terminal(w, project, results, scorecard, report.Options{Color, Now, Before}) error
report.JSON(w, project, results, scorecard, opts) error
report.Build(project, results, scorecard, opts) report.Report
```
Findings are deduped and ranked inside `Build` (`engine.Dedupe`); callers pass raw results.

### JSON schema, `schema_version: 1`
Bump the version on any rename, removal or type change; adding a field is not breaking.
```
schema_version  int
tool            "shipwise"
generated_at    RFC 3339, UTC
project         {root, languages[], frameworks[]}        (arrays never null)
score           {label: "known checks passing",
                 overall: Tally, before?: Tally,
                 categories: [{category, ...Tally, before?: Tally}]  sorted by name}
summary         {ran (pass+fail), pass, fail, not_checked, findings}
checks          [{tool, status: pass|fail|not_checked, reason?, findings: count}]
findings        [{id, tool, rule_id, title, risk, solution,
                  severity: critical|high|medium|low|info, category,
                  location: {file, line?, column?}, cwe?, owasp?,
                  remedy?: {kind: "upgrade", ecosystem, package, from, to}}]  worst first
not_checked     [{tool, reason}]
Tally           {pass, fail, not_checked, total, percent: int|null}
```
`percent` is `null` when no check ran: there is no score then. `before` keys appear only when a before scorecard was given.

## Verify
```bash
gofmt -l . | (! grep .)
go vet ./...
go test ./...
```

## Gotchas
- Wording rule (tested in `TestWording`): output never contains "secure", "safe" or "100%". Scores print as `N/100`, never with `%`, so a full pass reads `100/100`. Fixture text must avoid those words too, or the test fails for the wrong reason.
- Pad table cells before adding ANSI colors: escape codes count toward `%-8s` widths but are invisible on screen.
- The before → after column labels are the constants `BeforeLabel`/`AfterLabel`.
- `remedy` (added in #38, still schema v1) is present only when `shipwise fix --finding <id>` can try an automatic fix; the key is absent, never null, otherwise. The terminal prints `Auto-fix: shipwise fix --finding '<id>'`. The id is shell-quoted (`shellQuote`) because OSV ids contain `|`, which would pipe the command when pasted. `fix` automates only direct npm dependencies today and refuses others with a reason, writing nothing.
- An area present only in the before scorecard renders `—` and "not checked in this run".
