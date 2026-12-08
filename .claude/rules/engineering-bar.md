# Engineering Bar (all modules)

- A task is done only when its acceptance criteria pass with automated tests. Compiling is not evidence.
- New behavior → new tests. Bug fix → regression test first. Never delete or weaken a test to get green.
- Follow `CLAUDE.md` exactly; if a rule there seems wrong, stop and report — do not silently deviate.
- Shipwise is a security tool, so it must be safe itself: every binary Shipwise downloads goes through `internal/toolchain` (pinned version + sha256); the user's own project toolchain (git, npm/pnpm/yarn, go, pytest, cargo, local node_modules/.bin, never npx) runs from PATH (decision #22), subprocesses use argv (never a shell string), user code never leaves the machine unless the user opted in, and no fix is written to the user's files without approval.
- Honest reporting: a check that did not run is reported as `not checked`, never as `pass`. Never claim "100% secure".
- No secrets in code, test fixtures excepted (fake, clearly marked).
- Prefer the smallest correct change. No speculative abstractions, no unrelated refactors in a task PR.
- Comments explain *why*, especially a platform quirk; name the failure it prevents.
- New third-party dependency → justify it in the PR (maintenance, license, size, alternatives).
- Library/API usage: when unsure of a current API, look it up (context7 MCP or official docs) instead of guessing.
- Verify light, don't loop: run the specific tests you touched plus your module's Verify commands once, then report.
