---
type: state
owner: orchestrator
updated: 2026-12-09
---

# Project state (orchestrator-edited; keep under 60 lines)

## Done
- 2026-12-09: #48 qa fix e2e + go build no longer writes into the project (closes #34, #45). #49 built-in Guard capability/exfil checks (closes #43). #4 closed (stale).
- 2026-12-09: #46 OSV Remedy target must have no known advisory (closes #37). #44 Remedy shown in JSON + terminal report (closes #38).
- 2026-12-09: #40 MCP `verify_fix` (keep:false default via `ProveOptions.Trial`; Phase 2/3 agent side done). #39 x/sys v0.44.0 (self-scan clean).
- 2026-12-09: #36 `shipwise fix --finding` npm upgrade with proof in a temp copy (closes #21; Phase 3 core done). Stale remote agent branches deleted (all contained in main).
- 2026-12-09: #31 structured upgrade `Remedy` on OSV findings (closes #23).
- 2026-12-09: #30 fix proof core (`shipwise fix --patch`, apply → verify → keep/revert, `engine.Remedy`; #21 stays open for the OSV proposer). #29 Guard supply-chain + config hygiene (G3b). Also merged since Phase 1: #15 MCP, #18 fast OSV, #20 init+skills, #25 #26 qa fixtures, #27 Guard text/rule checks (G3).
- 2026-12-09: Phase 1 `shipwise scan` merged: #3 pipeline, #5 toolchain, #9 report, #11 Gitleaks/OSV/Semgrep/Biome/Ruff, #13 fixtures+e2e+CI (green). Real scan finds fake AWS key + lodash CVEs.
- 2026-12-09: repo bootstrapped. Team workflow adapted from the owner's Kraveil project (orchestrator + core, scanners, agent, report, qa); team guard suite 160/160. Go module skeleton with the shared contract `internal/engine` (`Finding`, `Scanner`, `Severity`, `Status`) and `shipwise version`.

## In flight
- core: #47 Guard G2 (changes requested: self-scan flags a base64 literal in guard_test.go) → #42 test time < 30 s.
- report: #50 HTML + SARIF + before/after. scanners: #51 deploy + web checks. qa: #52 release pipeline.
- After #47 merges: report G4 grade, agent G5 guard_* MCP tools, qa G6 field test, core `review|test|explain|deploy` commands, G2b package targets, G7 `--live`, Phase 7 registry.

## Next (Phase 1 — `shipwise scan`, see PLAN.md)
1. core: stack detection + parallel runner + dedupe + score
2. scanners: toolchain (pinned + sha256) and wrappers for Gitleaks, OSV-Scanner, Semgrep, Biome, Ruff
3. report: terminal + JSON report
4. qa: vulnerable fixture apps (Node/Express, Python/Flask) + e2e + CI

## Open owner decisions
- License (private repo for now; MIT or Apache-2.0 when it goes public).

## Baseline
- `go test ./...` green · team guards 160/160
