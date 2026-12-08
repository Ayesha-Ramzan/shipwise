---
type: plan
owner: orchestrator
updated: 2026-12-09
---

# Shipwise Guard (Phase 4) — owner decision 2026-12-09

`shipwise guard <target>` scans MCP servers, agent skills/plugins and agent configs **before** the user
trusts them. Same binary, offline by default. Tagline fit: install agent tools with proof, not hope.

## Targets
- Agent config: `.mcp.json`, `~/.claude.json`, `claude_desktop_config.json`, `.cursor/mcp.json` (every
  server listed). No target → discover these automatically.
- Local MCP server or skill folder.
- Package: `npm:<pkg>`, `pypi:<pkg>`, git URL → downloaded into a temp dir, **never executed**.

## Checks (each: pass / fail / not_checked; rule IDs `guard/...`)
1. **Tool poisoning** — names, descriptions, param descriptions, prompts, resources, SKILL.md: hidden
   instructions ("ignore previous", "do not tell the user", "before using any other tool"), invisible
   Unicode (zero-width, tag chars, bidi), base64/hex blobs, instructions aimed at other tools.
2. **Dangerous capabilities** — Semgrep wrapper + Guard rule pack (JS/TS, Python, Go): shell exec,
   eval, file access outside the project, credential paths and env reads, network calls, `postinstall`.
3. **Exfiltration flow** — credential source reaching a network sink in the same server → critical.
4. **Supply chain** — OSV on dependencies; unpinned launch (`npx -y pkg`, `@latest`, unversioned
   `uvx`); typosquat-like names. Package age/maintainer: `--online` only, else not_checked.
5. **Config hygiene** — plaintext keys in config `env`, broad filesystem roots, the same tool name from two
   servers (shadowing).
6. **Rug-pull lock** — `shipwise guard lock` writes `shipwise-guard.lock` (hash of each tool's name,
   description, schema); later runs flag changes.
7. **Live (`--live`, opt-in)** — start the server in a sandbox (no network, temp HOME, read-only project)
   only for `tools/list`. Never call tools.

## Output
Findings through the normal pipeline; terminal + JSON (+ SARIF when it exists). Per server: grade A–F
and "N of M known checks pass", plus checks not run. Never "safe"/"secure": "No known issues found in
N checks". Exit code fails on high/critical (CI gate, pre-install hook).

## Agent integration
MCP tools `guard_config`, `guard_server`, `guard_package`; `shipwise init` adds a skill + rule:
"Before adding any MCP server, skill or plugin, run shipwise guard on it and show the user the result."

## Registry (Phase 7, later)
CI scans top public servers/skills → static JSON + site with grade and date. A critical finding goes
privately to the maintainer first and stays off the page 30 days or until fixed; maintainers can
dispute or request a rescan. Public packages, static scans only; untrusted code never runs in CI
outside the sandbox.

## Rules
- Ideas from other MCP scanners may be reimplemented; code copied only under MIT/Apache-compatible
  licenses with attribution (check the license before reading code to borrow). No GPL/AGPL.
- Fixtures in `testdata/guard/`: harmless "malicious" servers (poisoned description, ~/.ssh read sent to
  a localhost stub, unicode-hidden text, rug-pull change) and clean servers for false positives.
- No real secrets, no real outbound exfiltration anywhere, including tests.

## Task split (by roster ownership)
| # | Module | Packet | Depends on |
|---|---|---|---|
| G1 | qa | `testdata/guard/` fixtures + expected-findings READMEs | — (starts now) |
| G2 | core | `shipwise guard` command, target resolution (config/folder/npm/pypi/git, no exec), engine wiring, lock file | Phase 3 core work |
| G3 | scanners | poisoning + unicode checks, Guard Semgrep rule pack, exfil flow, supply-chain + config hygiene checks | #12, G2 interface |
| G4 | report | per-server grade A–F, "N of M", wording | G2 |
| G5 | agent | MCP tools guard_* + init skill/rule | #16, G2 |
| G6 | qa | e2e + CI gate; run on 5 real public MCP servers → `kb/guard-field-test.md` | G1–G5 |
| G7 | core | `--live` sandboxed tools/list | G2 (hard task) |

## Done when
Every planted issue in the fixtures is caught, clean fixtures have zero high/critical findings,
`go test ./...` + e2e green, and a 5-real-server run (results + false positives) is written up in `kb/`.
