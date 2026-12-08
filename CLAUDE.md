# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What Shipwise is

**Shipwise** is a free, lightweight, single-binary toolkit (Go) that finds and fixes bugs and security
problems in a user's project and proves every fix with tests. It runs three ways from the same binary:

1. **CLI** — `shipwise scan | fix | review | test | explain | deploy`
2. **MCP server** — `shipwise mcp`, so the user's own coding agent (Claude Code, Cursor, Codex, …) can call it
3. **`shipwise init`** — installs the MCP config, skills and rules into the user's agent setup

Tagline: *Ship with proof, not hope.* Full plan: `PLAN.md`.

## Product rules (owner decisions, 2026-12-08/09)

- **Never claim "100% secure" or "unhackable"** — in code, output, docs or marketing. The promise is:
  every known check runs, every fix is verified by tests, and anything not checked is reported as
  `not checked`. The score means "N% of known checks pass".
- **Fix proof:** no fix stays in the user's tree unless build + tests + re-scan pass; otherwise it is
  reverted automatically. Nothing is written without the user's approval.
- **Offline and free by default.** User code never leaves the machine unless the user opts in to a
  cloud LLM. AI is optional; scanning works without it.
- **Final report** is before → after: score per area, and per finding the problem, risk, solution,
  fix status and code diff; remaining manual items listed separately.
- **Not built:** anything that hides that code was AI-generated or evades AI-code detectors. "Slop
  cleanup" (dead code, noise comments, needless abstraction) is allowed as a quality feature.
- Wrap external scanners as pinned, checksum-verified binaries; copy code from other projects only
  under MIT/Apache-compatible licenses, with attribution. No GPL/AGPL code.

## How we work

The owner writes Roman Urdu — reply in simple Roman Urdu with a clear recommendation. Code, docs,
issues, PRs and commits are in English.

**The team.** One **orchestrator** session (main checkout, `main`) and five module agents —
**core**, **scanners**, **agent**, **report**, **qa** — each its own Claude Code session in its own
worktree (`.claude/worktrees/<name>` on `agent/<name>`). An agent edits only the paths it owns
(`.claude/team/roster.json`, enforced by hooks) and reaches `main` only through a reviewed,
squash-merged PR on the private GitHub remote (`Ayesha-Ramzan/shipwise`).
Your SessionStart briefing says which role you are. Protocol: `.claude/rules/team-protocol.md`;
overview: `kb/how-the-team-works.md`.

**If you are the orchestrator:** your persona (`.claude/team/personas/orchestrator.md`) governs.
Turn owner decisions into task packets (`/assign-task`), review (`/review-pr`), merge (`/merge-pr`).
Run `/orient` at session start.

**If you are a module agent:** the task packet *is* the approved plan. Follow `/task-start` → work →
`/verify` → `/ship-pr`. When the packet is unclear or wrong, use `/conflict-report`.

**Everyone:** correct bad requests instead of silently complying; verify light, don't loop; durable
knowledge goes in `kb/`, not chat. Commits and PRs carry no Claude attribution; author is Ayesha Ramzan.

## Current state
@kb/state/project-state.md

## Layout

| Path | Module | What |
|---|---|---|
| `cmd/shipwise/` | core | `main` |
| `internal/cli/` | core | command wiring |
| `internal/detect/` | core | stack detection |
| `internal/engine/` | core | `Finding`, `Scanner` interface, runner, dedupe, score |
| `internal/fixproof/` | core | apply → verify → keep/revert |
| `internal/toolchain/` | scanners | pinned, checksum-verified tool downloads |
| `internal/scanners/` | scanners | one wrapper per external scanner |
| `internal/checks/` | scanners | built-in checks (headers, auth per route, cross-layer) |
| `internal/mcp/`, `internal/initcmd/`, `skillpack/` | agent | agent integration |
| `internal/report/` | report | terminal, HTML, JSON, SARIF, before/after |
| `testdata/`, `e2e/`, `.github/workflows/` | qa | fixtures, end-to-end, CI, release |

## Commands

Go is installed per-user at `~/.local/share/go` (`~/.local/bin/go`).

```bash
go build -o bin/shipwise ./cmd/shipwise   # build
go test ./...                             # unit tests (fast)
go test -tags e2e ./e2e/...               # end-to-end against testdata/ fixtures
go vet ./... && gofmt -l .                # lint
python3 .claude/team/tests/test_team_engine.py   # team guards
.claude/team/bin/team status              # agents, worktrees, guard blocks
```
