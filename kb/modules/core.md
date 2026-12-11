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
- `internal/cli/scan.go` — `shipwise scan [--format terminal|json] [--output f] [--timeout d] [path]`: detect → run → score → `report.Terminal`/`report.JSON`.
- `internal/cli/fix.go` — `shipwise fix --patch f.diff [--finding ID] [--yes] [--allow-dirty] [--quick|--deep] [--timeout d] [--scan-timeout d] [--recover] [path]`: baseline scan → show diff → ask → `fixproof.Prove` → before/after report. Exit 0 kept, 1 declined/reverted, 2 usage/refused, 3 restore failed.
- `internal/fixproof/patch.go` — `ParsePatch`, strict unified-diff applier (exact context, bounded offset, no fuzz).
- `internal/fixproof/apply.go` — `Apply` → `*Undo` (`Restore`/`Commit`/`Files`), crash journal, `Recover`, `Pending`, git dirty check.
- `internal/fixproof/verify.go` — `Verify`/`VerifyWith` → `Outcome` (builds, tests, re-scan, fixed/introduced/unverified, `Proven`).
- `internal/fixproof/suites.go` — per-ecosystem build/test commands, related-test selection, pass/fail count parsers.
- `internal/fixproof/proof.go` — `Prove`: apply → verify → keep or restore (shared by `shipwise fix` and MCP `verify_fix`).
- `internal/fixproof/diff.go` — `UnifiedDiff`: Myers line diff (prefix/suffix trimmed, O(D²) memory, replace-all past 2000 edits). Its output is exactly what `ParsePatch` accepts.
- `internal/fixproof/upgrade.go` — `PlanUpgrade` (OSV `Remedy` → npm plan, validation only) and `ProveUpgrade` (temp copy, `npm install --ignore-scripts`, verify, manifest + lockfile patch). `Dirty` is the early git check.
- `internal/cli/guard.go` — `shipwise guard [--format] [--output] [--online] [--live] [--timeout] [target]`: config file → `guard.ParseConfig` + `CheckServerConfig` (+ `CheckPackageAge`, tool shadowing from `guard.ToolNames`), folder or local server script folder → `CheckText` over source text, `CheckSkills`, `GuardDeps.FolderScanners` (Guard semgrep + OSV). No target → discovery (`.mcp.json`, `.cursor/mcp.json`, `~/.claude.json` user + `projects.<cwd>`, `os.UserConfigDir()/Claude/claude_desktop_config.json`). Exit 1 on high/critical, 2 usage and package/git targets (G2b).
- `internal/cli/guard_live.go` + `guard_sandbox_linux.go` — `--live` (opt-in, Linux): starts each stdio server once in a sandbox and asks only `tools/list` (never calls a tool). The sandbox is a user + mount + network namespace mapped to the user, with the project read-only, the real home hidden (unless the project or binary lives in it), a temporary HOME/TMPDIR, a clean environment (no config `env`, so no secret reaches the server) and no network route. The listing feeds `guard.CheckText` (tool names and descriptions) and tool shadowing; a server that cannot start is `not_checked`, never a pass. `__guard-sandbox-exec` is the hidden helper subcommand, not part of the usage.
- `internal/cli/registry.go` — `shipwise registry build --list packages.json --out dir [--online] [--hold-days 30] [--timeout]`: scans each listed package (or local folder) with the Guard folder checks and writes `index.json`, a static `index.html` (inline style, no script, every field escaped) and `state.json` (first day each package was held). A critical finding withholds the entry's grade, scores and severities for the hold period, then publishes it; a later scan without one clears the hold at once. Policy: `registry/README.md`.
- `internal/cli/fix_upgrade.go` — `shipwise fix --finding ID` without `--patch`: plan → network consent → prove in the copy → show diff (long diffs saved to a temp file) → ask → `Apply` → real-tree rescan report → manual `npm install` step.
- `internal/fixproof/run.go`, `proc_unix.go`, `proc_other.go` — argv runner, own process group killed on timeout, output cap.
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
- `engine.Finding.Remedy *engine.Remedy` (added for #21, additive) — `{Kind: RemedyUpgrade, Ecosystem, Package, From, To}`, set by a scanner only when the fix is deterministic. nil = no automatic fix. Never parse `Solution` prose instead.
- `fixproof.Prove(ctx, project, patch, baseline, ProveOptions) (Proof, error)` — **the** entry point for agents (MCP `verify_fix`). The caller must have the user's approval first. `Proof{Changed, Outcome, Kept}`. `ProveOptions.Trial` (added by agent in #40): restore the files after verification even when proven (a dry run; MCP `verify_fix` with `keep:false`). An error with empty `Changed` = refused before writing (`ErrPatch`, `ErrDirty`, `ErrPending`). An error with `Changed` set = the restore failed, so the journal is kept → `Recover`.
- `fixproof.Apply(ctx, root, patch, ApplyOptions{AllowDirty, JournalDir}) (*Undo, error)` and `Undo.Restore()` / `Commit()` — for callers that verify in their own way.
- `fixproof.VerifyWith(ctx, p, changed, baseline, Options{Scanners, Mode, Timeout, ScanTimeout, Targets}) Outcome`. `Proven` requires: no build failed, at least one test suite ran and passed, the re-scan ran with nothing new in the changed files, every baseline finding there was re-checked by its own tool, and every `Targets` ID is fixed. Modes: `ModeDefault` (related tests, else full), `ModeQuick` (related only), `ModeDeep` (full).
- `fixproof.Recover(root, journalDir) (bool, error)` / `Pending(root, journalDir) bool`.
- `fixproof.PlanUpgrade(root, finding) (UpgradePlan, error)` → `ErrNoAutoFix` unless the finding is an npm `Remedy` for a **direct** dependency with an exact or `^`/`~` spec next to a `package-lock.json`. `fixproof.ProveUpgrade(ctx, project, plan, baseline, Options) (UpgradeProof, error)`: the caller must have **network consent** first (decision #22.2). `UpgradeProof.Patch` is set only when proven; write it with `Apply`.

## Verify
```bash
gofmt -l . | (! grep .)
go vet ./...
go test -race ./...
go run ./cmd/shipwise scan .
```

## Gotchas
- `guard` never executes a target and never prints a server's `args`/`env`/`headers` (they can hold secrets). It prints only names, package specs from `ParseLaunch`, and the masked guard findings. Tests assert that the FAKE key, a broken config's secret and `~/.claude.json` history never reach terminal or JSON output.
- How `guard` finds a server's local code: interpreter (`node`, `python3`, `bun`, `deno`, `tsx`, …) + its **first** non-flag argument, or a command that is a path; either must have a code extension. Later arguments are data (a database, a notes folder): scanning their folder would put the user's files into the report. `python -m`, binaries and unknown launchers are `not_checked`. The text check reads code + `package.json`/`server.json`/`manifest.json` only: `CheckText` prints decoded base64, and in other JSON/YAML that is often a credential. Relative paths are resolved from the project (config folder, parent of `.cursor/`, or the `projects.<path>` scope). User-level configs have an unknown working directory, so a relative script is `not_checked`. A script directly in `/` or `$HOME` is refused (it would scan the whole home). Every server whose code is not checked is listed in `guard-server-code` (not_checked).
- `engine.Dedupe` keys on category+location+rule. In a **minified** config every server is on line 1, so two servers with the same guard rule would merge into one finding. Claude Code writes `~/.claude.json` indented, so this is rare; the proper fix (the key includes the finding ID for guard findings) needs a contract task.
- Folder results get ` (<folder>)` in the tool name, and their findings get the folder prefixed to `Location.File` and appended to `ID` when the folder came from a config. Without that, two servers' `index.js` findings would dedupe into one.
- Detection looks at the root and one directory level only, skipping hidden dirs, `node_modules`, `vendor`, venvs and build output — deeper manifests are mostly fixtures/examples (this repo's `testdata/`).
- `pyproject.toml` is matched with a regex (no TOML in stdlib); a framework name quoted elsewhere (e.g. in `keywords`) can produce a false positive. Acceptable: detection only decides which scanners run.
- A scanner that ignores `ctx` is reported not_checked at its deadline, but its goroutine lives until `Scan` returns. Panics inside goroutines the scanner starts itself cannot be recovered by the runner and crash the process.
- Fix proof runs the **user's own toolchain from PATH** (git, go, npm/pnpm/yarn, python -m pytest, cargo, `node_modules/.bin/{jest,vitest}`). Decision #22.6: argv only, never `sh -c`, never `npx` (it can download and run packages the project does not have). `internal/toolchain` is only for binaries Shipwise downloads.
- No tests found ⇒ tests `not_checked` ⇒ fix **reverted** (decision #22.4, no opt-in flag). Same for `--quick` with no related tests.
- Undo restores the patched files only: bytes, mode, mtime, plus created files and dirs. Side effects of the build/test commands themselves (`dist/`, caches, `.pytest_cache`) are not undone. pytest runs with `-p no:cacheprovider` to keep that small.
- Re-scan compares findings by tool+rule+file (counts), not `Key()`. Key includes the line, so an edit above a finding would otherwise show it as "fixed" plus "new". A baseline finding whose tool was not_checked on the re-scan is `Unverified`, never fixed.
- Related-test selection falls back to the full suite only when it ran **zero** tests. A timeout must not trigger a second full-suite run.
- `go test -json` is parsed for counts; users see the plain lines (`goJSONText`). Go's runtime turns a SIGSEGV sent by `kill` into exit 2, so tests simulate a crash with SIGKILL.
- Runners are detected at the project root only. Monorepo sub-packages are not built or tested yet.
- Journal: `~/.cache/shipwise/fixproof/<sha256(root)[:8]>.json`, published with a hard link so two concurrent fixes on one project cannot both start. Remove it only through `--recover` (deleting it by hand loses the originals). The one exception is `ErrJournalLeft`: a **kept** fix whose journal could not be removed. Then `--recover` would undo the proven fix, so the user deletes the file by hand. Both cases exit 3.
- `writeAtomic` uses a fixed temp name per target (`.<name>.shipwise-tmp`, `tempName`). Apply refuses if that name is already taken, so a temp found later is provably Shipwise's, and restore/Recover delete it after a crash mid-write. `Recover` re-validates every journal path before writing.
- Errors: `ErrRestoreFailed` can come from Apply itself (a failure mid-write, then the restore fails too) with an empty `Proof.Changed`. Callers must check it **before** treating an empty `Changed` as "refused, nothing written".
- `Proven` needs every existing build step to **pass**: a build that timed out or could not run blocks the fix like a failed one. jest/vitest "No tests found" counts as no tests (`nodeNoTests`), not a pass.
- Upgrades (decisions #22.2/.3): consent once per run (`--yes` counts); `npm install --ignore-scripts --no-audit --no-fund` runs **only in a temp copy** (no `.git`, `node_modules`, venvs); only manifest + lockfile reach the user's tree; their `node_modules` is never touched, so the user runs `npm install` themselves. `Remedy` name/version come from the vulnerability DB and are regex-checked before argv. pnpm/yarn, transitive deps (overrides) and other ecosystems: `ErrNoAutoFix`, not automated yet.
- The "fixed" check for upgrades compares by tool+rule+file and the rule includes the version (`lodash@4.18.0`). So an upgrade target that is itself vulnerable shows as "1 fixed, 1 new" → not proven. That is correct: the real 2026-12-09 run caught OSV proposing lodash 4.18.0, which a newer advisory affects.
- The report JSON does not carry `Remedy` (report's view model). `fix` uses engine findings directly, so it is unaffected.
- Changed paths go to runners as `./path` (`asArg`), so a file named like a flag stays a file. ParsePatch refuses `+`/`-`/context lines outside a parsed hunk and git blocks without `---/+++` (empty files): what is applied must equal what the user approved.
- Claude Code's worktree guard refuses git commands aimed outside the worktree. Run demo repos from a script file in the scratchpad.
