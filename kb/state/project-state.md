---
type: state
owner: orchestrator
updated: 2026-12-09
---

# Project state (orchestrator-edited; keep under 60 lines)

## Done
- 2026-12-09: #36 `shipwise fix --finding` npm upgrade with proof in a temp copy (closes #21; Phase 3 core done). Stale remote agent branches deleted (all contained in main).
- 2026-12-09: #31 structured upgrade `Remedy` on OSV findings (closes #23).
- 2026-12-09: #30 fix proof core (`shipwise fix --patch`, apply → verify → keep/revert, `engine.Remedy`; #21 stays open for the OSV proposer). #29 Guard supply-chain + config hygiene (G3b). Also merged since Phase 1: #15 MCP, #18 fast OSV, #20 init+skills, #25 #26 qa fixtures, #27 Guard text/rule checks (G3).
- 2026-12-09: Phase 1 `shipwise scan` merged: #3 pipeline, #5 toolchain, #9 report, #11 Gitleaks/OSV/Semgrep/Biome/Ruff, #13 fixtures+e2e+CI (green). Real scan finds fake AWS key + lodash CVEs.
- 2026-12-09: repo bootstrapped. Team workflow adapted from the owner's Kraveil project (orchestrator + core, scanners, agent, report, qa); team guard suite 160/160. Go module skeleton with the shared contract `internal/engine` (`Finding`, `Scanner`, `Severity`, `Status`) and `shipwise version`.

## In flight
- core: #33 x/sys v0.44.0 → then Guard G2.
- agent: #32 `verify_fix` MCP tool (hard task; keep:false default, never allow_dirty over MCP). #35 resolved: grant proof.go/proof_test.go (24 h) for additive `ProveOptions.Trial`.
- Queued (max two agents active): scanners #37 Remedy target must have no known advisory (real lodash fix is refused until then: 4.18.0 is itself vulnerable) · report #38 Remedy in JSON/terminal · qa #34 fix e2e. Not yet assigned: Guard G4 report grade, G5 agent tools, G6 qa e2e, G7 live. scanners stopped (idle).
- Messaging: sessions launch with `--name <role>` but still list as one shared display name → use `team send <agent> …`.

## Next (Phase 1 — `shipwise scan`, see PLAN.md)
1. core: stack detection + parallel runner + dedupe + score
2. scanners: toolchain (pinned + sha256) and wrappers for Gitleaks, OSV-Scanner, Semgrep, Biome, Ruff
3. report: terminal + JSON report
4. qa: vulnerable fixture apps (Node/Express, Python/Flask) + e2e + CI

## Open owner decisions
- License (private repo for now; MIT or Apache-2.0 when it goes public).

## Baseline
- `go test ./...` green · team guards 160/160
