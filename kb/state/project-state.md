---
type: state
owner: orchestrator
updated: 2026-12-09
---

# Project state (orchestrator-edited; keep under 60 lines)

## Done
- 2026-12-09: Phase 1 `shipwise scan` merged: #3 pipeline, #5 toolchain, #9 report, #11 Gitleaks/OSV/Semgrep/Biome/Ruff, #13 fixtures+e2e+CI (green). Real scan finds fake AWS key + lodash CVEs.
- 2026-12-09: repo bootstrapped. Team workflow adapted from the owner's Kraveil project (orchestrator + core, scanners, agent, report, qa); team guard suite 160/160. Go module skeleton with the shared contract `internal/engine` (`Finding`, `Scanner`, `Severity`, `Status`) and `shipwise version`.

## In flight
- core #21 fix proof (decisions in #22; OSV proposer after scanners #23) · scanners #28 Guard supply-chain/config (then #23 Remedy). Merged since Phase 1: #15 MCP, #18 fast OSV, #20 init+skills, #25 #26 fixtures, #27 Guard text/rule checks. Next Guard: G2 core command, G4 report grade, G5 agent tools, G6 qa e2e, G7 live.

## Next (Phase 1 — `shipwise scan`, see PLAN.md)
1. core: stack detection + parallel runner + dedupe + score
2. scanners: toolchain (pinned + sha256) and wrappers for Gitleaks, OSV-Scanner, Semgrep, Biome, Ruff
3. report: terminal + JSON report
4. qa: vulnerable fixture apps (Node/Express, Python/Flask) + e2e + CI

## Open owner decisions
- License (private repo for now; MIT or Apache-2.0 when it goes public).

## Baseline
- `go test ./...` green · team guards 160/160
