---
type: module
owner: report
updated: 2026-12-09
---

# Module: report

## Code map
- `internal/report/report.go` — view model `Report` (also the JSON document), `Build`, `Options`, `Fix`/`FixStatus`, `SchemaVersion`, `ScoreLabel`.
- `internal/report/terminal.go` — `Terminal`: header, score (optional Before → After columns), findings by severity, not checked, checks line; the shared per-finding block (`finding`: problem, where, risk, solution, fix status, auto-fix command, diff); ANSI colors only when `Options.Color`.
- `internal/report/json.go` — `JSON`: indented, HTML escaping off.
- `internal/report/html.go` — `WriteHTML`, `WriteCompareHTML`: one self-contained file (`html/template`, inline CSS, no JS, CSP hash).
- `internal/report/sarif.go` — `WriteSARIF`: SARIF 2.1.0.
- `internal/report/compare.go` — `Compare(before, after Report) Diff`, `WriteCompareTerminal`.
- `internal/report/report_test.go`, `formats_test.go` — golden tests (`testdata/*`, regenerate with `go test ./internal/report -update`), wording rule over every format, colors, JSON schema, HTML escaping / self-containment / CSP, SARIF validator, Compare table tests.
- CLI wiring lives in `internal/cli/scan.go` (core-owned; `--format terminal|json`, `--output`, TTY/`NO_COLOR` check). **`--format html|sarif` and the before → after view are not wired yet** (#50 exposes the functions only).

## Public interfaces
```go
report.Terminal(w, project, results, scorecard, report.Options{Color, Now, Before, Fixes, ToolVersion}) error
report.JSON(w, project, results, scorecard, opts) error
report.WriteHTML(w, project, results, scorecard, opts) error
report.WriteSARIF(w, project, results, scorecard, opts) error
report.Build(project, results, scorecard, opts) report.Report

d := report.Compare(beforeReport, afterReport)        // two Build results
report.WriteCompareTerminal(w, d, opts) error
report.WriteCompareHTML(w, d, opts) error
```
Findings are deduped and ranked inside `Build` (`engine.Dedupe`); callers pass raw results.
`Options.Fixes map[string]report.Fix` (by finding ID) is how `fix` tells the report what it did: `Fix{Status: applied_tested|suggested|manual, Diff, Note}`. The report never decides a status by itself and does not import fixproof.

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
                  remedy?: {kind: "upgrade", ecosystem, package, from, to},
                  fix: {status: applied_tested|suggested|manual, diff?, note?}}]  worst first
not_checked     [{tool, reason}]
Tally           {pass, fail, not_checked, total, percent: int|null}
```
`percent` is `null` when no check ran: there is no score then. `before` keys appear only when a before scorecard was given.
`fix` is always present (added in #50, additive). Without information it is `suggested` when the finding has a `remedy`, else `manual`; an unknown status string also falls back to that, so nothing can overclaim.

### SARIF 2.1.0 mapping
- `ruleId` = `tool/rule_id` (two tools with the same rule name stay separate rules); `ruleIndex` points at `tool.driver.rules`.
- level: critical, high → `error`; medium → `warning`; low, info → `note`. Rule `properties.security-severity` (9.5 / 8.0 / 5.0 / 3.0 / 0.0) only for categories security, secret, dependency.
- `locations` only when the finding has a file; `region` only when it has a line; `uriBaseId` is `%SRCROOT%`; an absolute path inside the project is made relative, one outside becomes a `file://` URI.
- A check that did not run is a `warning` in `invocations[0].toolExecutionNotifications` ("not checked: tool: reason"). Fix status, remedy, CWE and OWASP ride in `results[].properties`.
- Validated by `validateSARIF` in `formats_test.go` (required properties, enums, `ruleId`/`ruleIndex` agreement). The official JSON schema is not vendored.

### Compare (`Diff`)
- Matching is by finding ID (tool + rule + location). A fix that shifts code to another line shows the old finding as fixed and the same problem as new; it errs towards showing more.
- `Fixed` = gone **and** its tool ended pass/fail in the after scan. A finding whose tool did not run again is `NotConfirmed`, never fixed (otherwise a missing scanner would look like a fix).
- `Manual` = open findings (still open or new) whose fix status is `manual`.
- `Score` is the after score with `Before` filled per area; an area missing on one side shows `—`.

## Verify
```bash
gofmt -l . | (! grep .)
go vet ./...
go test ./...
```

## Gotchas
- Wording rule (tested in `TestWording`, all formats): output never contains "secure", "safe" or "100%". Scores print as `N/100`, never with `%`, so a full pass reads `100/100`. That also rules out `width:100%` in the HTML CSS (use `<progress>`) and `'unsafe-inline'` in the CSP (use the style's sha256). Fixture text must avoid those words too.
- HTML: `html/template` escapes `'` and `+` inside attributes (`&#39;`, `&#43;`); browsers decode them, so tests must `html.UnescapeString` before comparing the CSP. Do not add a `<link>`, `<img>`, `url()` or script: `TestHTMLSelfContained` fails on any fetchable reference.
- Pad table cells before adding ANSI colors: escape codes count toward `%-8s` widths but are invisible on screen.
- The before → after column labels are the constants `BeforeLabel`/`AfterLabel`.
- `remedy` (#38) is present only when `shipwise fix --finding <id>` can try an automatic fix; the key is absent, never null, otherwise. The terminal prints `Auto-fix: shipwise fix --finding '<id>'`, shell-quoted (`shellQuote`) because OSV ids contain `|`. The command is not offered once the fix is applied or the finding is gone (`offerAutoFix`). `fix` automates only direct npm dependencies today and refuses others with a reason, writing nothing.
- An area present only in the before scorecard renders `—` and "not checked in this run".
- Severity is derived from the severity word (`Finding.rank`), not stored, so a `Report` read back from JSON still groups correctly.
- `engine.Dedupe` merges the same rule at the same place from two tools, so test fixtures that need two findings must differ in file or line.
