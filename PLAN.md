# Shipwise plan

*Ship with proof, not hope.* Owner decisions: 2026-12-08/09 (see `CLAUDE.md` "Product rules").

## Why it exists

Developers need 5–10 separate tools to review code, find bugs, check security, run tests and check
deployment. Shipwise does all of it in one free, offline-first binary, and works inside the coding
agent people already use.

## Gap in existing tools (research 2026-12-08)

| Tool | Does | Missing |
|---|---|---|
| local-review | LLM review of a git diff, Ollama, pre-commit gate | no scanners, no tests |
| VulnSink | wraps SAST tools, LLM filters false positives, fixes | security only |
| SecureFix | LLM fixes from a scan report, per-fix approval | security only |
| mycop | Rust AST security scan, AI fix, MCP | no tests, no deploy |
| sarix | SARIF output, GitHub code scanning | no fixes |
| Codex Security CLI | find / confirm / fix vulnerabilities | security only |
| app-auditor, Aegis, node-deploy-check | production readiness | deploy only |

Ideas we take (reimplemented, not copied): false-positive filtering (VulnSink), per-fix approval
(SecureFix), multi-LLM fan-out + exit-code gate (local-review), SARIF (sarix), MCP (mycop).

## What makes it different

1. **Fix proof loop** — apply → build + tests + re-scan → keep, or revert automatically.
2. **Cross-layer analysis** — frontend API calls ↔ backend routes ↔ DB schema mismatches; auth missing on one route.
3. **One ranked list** — findings from every tool deduped into root causes; top issues first.
4. **Works inside the user's agent** — MCP server + skills + rules; the agent does the fixing.
5. **Honest score** — before → after, "N% of known checks pass", skipped checks listed.
6. **Smart test selection** — by stack, by changed files, by risk; modes quick / standard / deep.
7. **Safe itself** — pinned + checksum-verified tools, signed releases, offline by default.

## Checks

| Area | How |
|---|---|
| Code quality / bugs | Biome (JS/TS), Ruff (Python), golangci-lint (Go) |
| Complexity / duplication | Lizard, jscpd |
| Security (code) | Semgrep OSS rules |
| Secrets | Gitleaks (tree + history) |
| Dependencies | OSV-Scanner |
| Config / containers | Trivy, Hadolint |
| Project tests | run existing jest / vitest / pytest / go test |
| API | routes discovered → bad input, no auth, empty payloads |
| Frontend | Playwright smoke: pages load, console errors, broken links |
| Cross-layer | built-in (tree-sitter) |
| Deploy | build, env vars, Dockerfile, health check, security headers |
| Checklist | OWASP Top 10 + ASVS L1: pass / fail / not checked |

## Phases

| Phase | Outcome | Modules |
|---|---|---|
| 1 | `shipwise scan`: stack detection, toolchain, Semgrep/Gitleaks/OSV/Biome/Ruff wrappers, dedupe, score, terminal + JSON report | core, scanners, report, qa |
| 2 | `shipwise mcp` + `shipwise init` + skills pack | agent |
| 3 | `shipwise fix` with fix proof; smart test selection | core |
| 4 | cross-layer analysis, deploy checks, live API/frontend tests, before/after HTML report | scanners, report |
| 5 | release: goreleaser, signing, install script, marketplace listings | qa |
