---
name: shipwise-test
description: Run Shipwise project tests and, with user approval, generate baseline smoke tests when a project has no tests. Use for test coverage requests or unverified fixes that need tests.
---

# Shipwise project tests

1. Run `shipwise test --format json <project>`. Report existing suite results. If a runner is unavailable, timed out, or failed to discover the suite, report that reason and resolve the blocker before considering test generation.
2. When Shipwise finds no tests, explain that baseline generation uses an installed coding agent and runs generated tests in a temporary project copy. The agent can read the copy and may use its configured model provider. Get permission before invoking generation.
3. Run `shipwise test --baseline --format json <project>` with the interactive confirmation. Set `--agent` only if the user selects a supported CLI. For a host with no interactive stdin, `--yes` requires the user's explicit approval for both generation and keeping passing tests.
4. Report the resulting test files, passing test count, discovered routes or pages, and any skipped checks. Report in-process input validation cases separately when a route has a documented validation contract. A passing baseline is smoke coverage for the tests that ran. If this was needed for a pending fix, verify the original fix separately with `shipwise-fix`.

`not_checked` is never a pass. Generation may be unavailable for projects without statically discovered routes or pages.
