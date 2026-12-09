---
name: shipwise-fix
description: Fix one Shipwise finding with proof - explain it, propose the smallest patch, prove it with verify_fix (build, tests, re-scan), and apply it only after the user agrees. Use when the user asks to fix a specific finding or issue Shipwise reported.
---

# Shipwise fix (one finding)

## Steps

1. **Understand.** Call `explain_finding` with the project path and the finding id. Read the problem, risk, solution and code excerpt.
2. **Propose a minimal patch.** Change only what the finding needs. No refactors, no unrelated edits. Write it as a unified diff (paths relative to the project root). For a leaked secret: remove it from the code, load it from the environment, and tell the user to rotate the secret (removing it does not make it safe again: it is still in git history).
3. **Ask before proving.** Tell the user what you will change and why, in one or two sentences, and that Shipwise will apply the patch temporarily to test it and then put the files back. Wait for approval.
4. **Prove it.** Call `verify_fix` with the project path, the `patch`, the `finding_ids` it must fix, and `keep:false`. Shipwise applies the patch, runs the build, the tests and a re-scan, and restores the files exactly.
   - If it refuses because files have uncommitted changes or the project is not a git repository, tell the user; do not work around it.
   - If it says an earlier fix was interrupted, ask the user to run `shipwise fix --recover`.
5. **Show the proof:** the verdict, each build and test step with its status, findings fixed, new findings, and the diff.
6. **Apply only with agreement.**
   - `proven: true` and the user agrees → apply the same diff yourself, or call `verify_fix` again with `keep:true` if the user asked Shipwise to apply it.
   - `proven: false` → do not apply it. Report the finding as `not fixed` with the reasons, and offer a different patch.
7. **Report:** problem, risk, solution, status (`fixed and verified` / `not fixed`), the diff, and what was not checked (for example: "the project has no tests, so behavior was not verified").

If the server has no `verify_fix` tool (an older Shipwise), run the project's build and test commands yourself (e.g. `npm test`, `pytest`, `go test ./...`), then call `scan` again; keep the change only if everything passes, otherwise revert it completely.

## Rules

- Never call `verify_fix` with `keep:true` unless the user asked Shipwise to apply the change.
- Never claim a fix is verified when tests did not run. A project without tests is `not proven`; say "not verified: no tests".
- `not_checked` is never a pass.
- Never say the code is now "100% secure".
