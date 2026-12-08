---
name: shipwise-fix
description: Fix one Shipwise finding with proof - explain it, make the smallest patch, run the project's tests, re-scan, and revert if anything fails. Use when the user asks to fix a specific finding or issue Shipwise reported.
---

# Shipwise fix (one finding)

## Steps

1. **Understand.** Call `explain_finding` with the project path and the finding id. Read the problem, risk, solution and code excerpt.
2. **Tell the user** what you will change and why, in one or two sentences. Wait for approval if they have not already approved this fix.
3. **Patch minimally.** Change only what the finding needs. No refactors, no unrelated edits. For a leaked secret: remove it from the code, load it from the environment, and tell the user to rotate the secret (removing it does not make it safe again: it is still in git history).
4. **Prove it.**
   - Use the `verify_fix` tool when the server offers it.
   - Otherwise run the project's build and test commands yourself (e.g. `npm test`, `pytest`, `go test ./...`), then call `scan` again and check that the finding id is gone and no new finding appeared in the files you changed.
5. **Keep or revert.** Keep the fix only if build, tests and re-scan all pass. If anything fails, revert your change completely and report the finding as `not fixed` with the reason.
6. **Report:** problem, risk, solution, status (`fixed and verified` / `not fixed`), the diff, and what was not checked (for example: "the project has no tests, so behavior was not verified").

## Rules

- Never claim a fix is verified when tests did not run. Say "not verified: no tests" instead.
- `not_checked` is never a pass.
- Never say the code is now "100% secure".
