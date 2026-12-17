---
type: state
owner: orchestrator
updated: 2026-12-17
---

# Project state (orchestrator-edited; keep under 60 lines)

## Done
- 2026-12-17: #66–#71 added defensive application checks for issue #59. #72 capped the MCP scan summary, and #73 merged approval-gated baseline smoke-test generation into main at `7ba6911` with all three CI checks green.
- 2026-12-17: the skillpack follow-up covers compact findings, changed-line reviews and baseline testing on `agent/skillpack-scan-baseline`. The baseline gate distinguishes an unavailable runner from an absent suite, requires a reported passing test case, and re-checks project inputs before apply. [Static field check](../vibe-field-test.md) records the observed coverage on three public app snapshots.
- 2026-12-11: **license decided by the owner: MIT** (`LICENSE`, © 2026 Ayesha Ramzan). README now has install, Guard `--live`, registry, browser-smoke and license sections; PLAN's phase table marks what is done (✅) and partly done (◐).
- 2026-12-11: **v0.1.0 released** (first release): the tag ran the release workflow (tests with `-tags slow` green, goreleaser), and the draft was verified (checksums OK, linux/amd64 binary prints 0.1.0) and published with notes. Assets: 6 platform archives, checksums.txt + keyless cosign signature, install.sh. The repository is now public, as confirmed through GitHub.
- 2026-12-11: browser smoke test with Playwright + headless Chromium (`make browser-smoke`) loads the scan report and the registry page: no console error, no external request, no broken link/anchor, no duplicate id, no script. Screenshots reviewed.
- 2026-12-11: Guard registry: `shipwise registry build` scans a package list with the Guard checks and writes a static JSON + HTML registry; a critical finding is withheld for a 30-day hold (no grade, counts or severities on the page) and cleared at once when fixed. Starter list `registry/packages.json` (the five field-tested servers), policy in `registry/README.md`. Local-only by the owner's decision (no hosting).
- 2026-12-11: Phase 4 (Guard) complete: G6 field test written up (`kb/guard-field-test.md`), G7 `--live` sandboxed `tools/list` (Linux user/mount/net namespaces: read-only project, temp HOME, no network; never calls a tool), and tool shadowing now uses real tool names extracted from source/`tools.json` instead of the placeholder.
- 2026-12-11: cross-layer checks added (`crosslayer.New()`): frontend API calls vs backend routes, SQL tables vs schema. Browser smoke verifies the generated reports. Project tests and opt-in baseline generation cover application behavior.
- 2026-12-11: release tooling verified locally: all six goreleaser targets cross-build and `scripts/test-install.sh` passes 26/26. (Superseded by the v0.1.0 release above.)
- 2026-12-11: main pushed to `4af4e28` (origin in sync). Report PR #56 merged; #42 (slow tag, `go test ./...` 7 s) and #54 (`test`/`explain`/`review`/`deploy`) closed with evidence. No open issues or PRs.
- 2026-12-11: fixed the HTML/SARIF merge fallout on main: duplicate `dateOf`, gofmt in `report.go`, and a page template that had lost an `{{end}}`, a `</th>`, the `</footer>` and the "that ran" wording (the report goldens caught it). Also merged the remote `removePartialSnapshotFile` fix + Guard field-test record.
- 2026-12-09: #48 qa fix e2e + go build no longer writes into the project (closes #34, #45). #49 built-in Guard capability/exfil checks (closes #43). #4 closed (stale).
- 2026-12-09: #46 OSV Remedy target must have no known advisory (closes #37). #44 Remedy shown in JSON + terminal report (closes #38).
- 2026-12-09: #40 MCP `verify_fix` (keep:false default via `ProveOptions.Trial`; Phase 2/3 agent side done). #39 x/sys v0.44.0 (self-scan clean).
- 2026-12-09: #36 `shipwise fix --finding` npm upgrade with proof in a temp copy (closes #21; Phase 3 core done). Stale remote agent branches deleted (all contained in main).
- 2026-12-09: #31 structured upgrade `Remedy` on OSV findings (closes #23).
- 2026-12-09: #30 fix proof core (`shipwise fix --patch`, apply → verify → keep/revert, `engine.Remedy`; #21 stays open for the OSV proposer). #29 Guard supply-chain + config hygiene (G3b). Also merged since Phase 1: #15 MCP, #18 fast OSV, #20 init+skills, #25 #26 qa fixtures, #27 Guard text/rule checks (G3).
- 2026-12-09: Phase 1 `shipwise scan` merged: #3 pipeline, #5 toolchain, #9 report, #11 Gitleaks/OSV/Semgrep/Biome/Ruff, #13 fixtures+e2e+CI (green). Real scan finds fake AWS key + lodash CVEs.
- 2026-12-09: repo bootstrapped. Team workflow adapted from the owner's Kraveil project (orchestrator + core, scanners, agent, report, qa); team guard suite 160/160. Go module skeleton with the shared contract `internal/engine` (`Finding`, `Scanner`, `Severity`, `Status`) and `shipwise version`.

## Verification and remaining scope
- The application testing workflow includes the local health command and project-owned input-rejection tests. The tagged E2E suite checks that Shipwise runs an existing in-process API validation contract before attempting baseline generation.
- 2026-12-17 follow-up: lint, build, unit tests, `-tags slow`, and the full E2E suite passed. The init preview included the new test skill. After renaming the Biome report fixture and excluding the planted Guard rule sources, the offline self-scan completed with 12 Biome notices, no high or critical findings, and two skipped checks.
- 2026-12-11 on main: `go build ./...`, `go vet ./...`, `gofmt -l .` clean; `go test ./...` green in 7 s; `go test -tags e2e ./e2e/...` green (56 s); self-scan finds nothing.
- Official catalog publication depends on publisher enrollment and catalog review. The local Claude Code marketplace is available from a checkout. The follow-up also adds a local HTTP health check and resolves the Tailwind warnings and OSV timeouts reproduced on the three [field samples](../vibe-field-test.md).
- Module worktrees under `.claude/worktrees/` are kept for the next session; core and qa have uncommitted work there.

## Baseline
- `go test ./...` green · team guards 160/160
