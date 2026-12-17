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
| Project tests | run existing suites and offer approved smoke-test generation for projects with no tests |
| API | explicit local health endpoint check and project-owned route smoke tests |
| Frontend | Playwright smoke: pages load, console errors, broken links |
| Cross-layer | built-in (tree-sitter) |
| Deploy | build, env vars, Dockerfile, health check, security headers |
| Checklist | OWASP Top 10 + ASVS L1: pass / fail / not checked |

## Phases

| Phase | Outcome | Modules |
|---|---|---|
| 1 ✅ | `shipwise scan`: stack detection, toolchain, Gitleaks/OSV/Semgrep/Biome/Ruff, dedupe, score, terminal + JSON report, fixtures + e2e + CI | core, scanners, report, qa |
| 2 ✅ | `shipwise mcp` + `shipwise init` + skills pack | agent |
| 3 ✅ | `shipwise fix` with fix proof; smart test selection | core |
| 4 ✅ | **Shipwise Guard** (`shipwise guard`): scan MCP servers, skills and agent configs before trusting them (`--live` sandbox, tool shadowing, lock) | all |
| 5 ◐ | cross-layer analysis ✅, deploy checks ✅, browser smoke ✅ (Playwright), approval-gated baseline test generation ✅, before/after HTML report ✅, local read-only health checks ✅; project-specific negative-path tests remain a separate roadmap item | scanners, report |
| 6 ◐ | release ✅ (v0.1.0 published, goreleaser, signing, install script); Claude Code marketplace manifests ✅; public catalog listing needs publisher access and review | qa |
| 7 ✅ | local Guard registry ✅ (`shipwise registry build`, 30-day hold, disclosure policy); no hosting by the owner's decision | qa, report |

✅ done · ◐ partly done (the rest is listed in the row)

**Why Guard is Phase 4 (owner decision 2026-12-09):** it reuses Phase 1 (pipeline, Semgrep/OSV
wrappers, report) and Phase 2 (MCP tools, `init` skills), and does not need fix proof, so it lands
right after Phase 3 instead of waiting for cross-layer work. Its fixtures (qa) start early because qa is
idle; other Guard packets wait for in-flight work. The registry is deliberately last: a wrong public
"F" grade can damage a maintainer, so the scanner must be proven first. Spec: `kb/plans/guard.md`.
