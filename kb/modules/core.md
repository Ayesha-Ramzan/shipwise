---
type: module
owner: core
updated: 2026-12-09
---

# Module: core

## Code map
<!-- one line per main file: path — what it does. Keep current in every PR. -->
- `cmd/shipwise/main.go` — entry; forwards to `cli.Main`; blank-imports scanner packages so their `init()` registers them.
- `internal/cli/cli.go` — command dispatch, usage text, exit codes (0 ok, 1 high/critical finding, 2 usage).
- `internal/cli/scan.go` — `shipwise scan [--timeout d] [path]`: detect → run → dedupe → score → plain summary (temporary; report module replaces printing).
- `internal/detect/detect.go` — `Detect(root)`: languages/frameworks from package.json, requirements.txt, pyproject.toml, go.mod, Dockerfile.
- `internal/engine/finding.go` — the contract: `Finding`, `Severity`, `Category`, `Result`, `Project`, `Scanner`.
- `internal/engine/registry.go` — `Register` / `Registered`.
- `internal/engine/runner.go` — `Run` / `RunWithTimeout`: concurrent scanners, per-scanner deadline, panic/timeout → not_checked.
- `internal/engine/dedupe.go` — `Dedupe`: merge by `Key()`, keep highest severity, rank.
- `internal/engine/score.go` — `Score` → `Scorecard` (`Tally` overall + per category, not-checked list).

## Public interfaces
- `engine.Scanner` — `Name()`, `Applies(Project)`, `Scan(ctx, Project) Result`. Never return pass for a check that did not run; return `StatusNotChecked` + `Reason`. Honor `ctx` (timeouts and Ctrl-C cancel it).
- `engine.Register(Scanner)` — call from your package's `init()`; empty or duplicate names panic at startup. Ask core to add the blank import in `cmd/shipwise/main.go`.
- `engine.Result.Categories` (added 2026-12-09, additive) — the areas a check covers, so a pass counts toward that area's score. Finding categories are added automatically.
- `engine.Run(ctx, p, scanners) []Result` / `RunWithTimeout(..., d)` — results in scanner order; non-applicable scanners produce no result. Normalization: empty/unknown status → not_checked; `pass` with findings → `fail`.
- `engine.Dedupe([]Finding) []Finding` — order: severity desc, file, line, column, rule.
- `engine.Score([]Result) Scorecard` — `Tally{Pass, Fail, NotChecked}`; `Percent()` = floor(100·pass/total), `ok=false` when total is 0 (print "not available", never 0 or 100). not_checked stays in the denominator. In a failed result, an area fails only where it has findings (or all its areas, if it failed with none).
- `detect.Detect(root) engine.Project` — absolute `Root`; sorted, non-nil `Languages` (`javascript`, `typescript`, `python`, `go`) and `Frameworks` (`react`, `nextjs`, `express`, `prisma`, `flask`, `django`, `fastapi`, `docker`).
- `cli.Scan(ctx, args, scanners, stdout, stderr) int` — testable without the global registry.

## Verify
```bash
gofmt -l . | (! grep .)
go vet ./...
go test -race ./...
go run ./cmd/shipwise scan .
```

## Gotchas
- Detection looks at the root and one directory level only, skipping hidden dirs, `node_modules`, `vendor`, venvs and build output — deeper manifests are mostly fixtures/examples (this repo's `testdata/`).
- `pyproject.toml` is matched with a regex (no TOML in stdlib); a framework name quoted elsewhere (e.g. in `keywords`) can produce a false positive. Acceptable: detection only decides which scanners run.
- A scanner that ignores `ctx` is reported not_checked at its deadline, but its goroutine lives until `Scan` returns. Panics inside goroutines the scanner starts itself cannot be recovered by the runner and crash the process.
