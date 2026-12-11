---
type: state
owner: orchestrator
updated: 2026-12-11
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
- GitHub main was at `0d41553` (#47 merged) when checked on 2026-12-11. Seven issues were open (#42, #50, #51, #52, #53, #54, #55), plus report PR #56.
- Local integration includes the slow-tag tests (#42), HTML/SARIF and terminal fix comparisons (#50/#56), deploy and web checks (#51), release and installer setup (#52), MCP Guard and the Guard skill (#53/#55), and the four additional CLI commands (#54).
- Local Guard adds per-server grades, opt-in package source scanning (npm, PyPI and public GitHub), and tool-list locks based on a reviewed `tools.json` export.

## Verification and remaining scope
- The full unit suite passed with one Go worker. Guard CLI and binary fixture tests passed with the same limit. Installer fixture tests and GoReleaser config validation passed. Full e2e, race and cross-platform release verification were stopped to lower CPU usage.
- Guard G6 needs a completed field-test record. G7 needs a sandboxed live tool listing. Config shadowing still needs tool-list extraction.
- Phase 5 still needs cross-layer checks and live API/browser smoke tests. Phase 6 still needs release publication and marketplace listings. Phase 7 needs the public registry and disclosure workflow.

## Open owner decisions
- License (private repo for now; MIT or Apache-2.0 when it goes public).

## Baseline
- `go test ./...` green · team guards 160/160
