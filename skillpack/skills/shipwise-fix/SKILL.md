---
name: shipwise-fix
description: Fix one Shipwise root cause with proof - explain it, propose the smallest patch, prove it with verify_fix (build, tests, re-scan), and apply it only after the user agrees. Use when the user asks to fix a specific finding or issue Shipwise reported.
---

# Shipwise fix (one root cause)

## Steps

1. **Show the findings.** Reuse the current `scan` summary or run one if needed. Fetch the selected finding IDs with `explain_finding`, then show severity, location, risk, suggested fix and coverage gaps. Use a full CLI report only when required IDs were omitted.
2. **Propose a minimal patch.** Write a unified diff with paths relative to the project root. For a leaked secret, remove the value from source and tell the user to revoke and rotate it.
3. **Present the diff.** Explain the changes and identify the verification commands. If missing tests block proof, offer the `shipwise-test` workflow before retrying.
4. **Request approval and verify.** Call `verify_fix` with the project path, the patch, and the finding IDs it must fix. Use `keep:false` when the user wants proof only and `keep:true` for approval to verify and apply. The tool requests approval through the MCP client and executes verification in a temporary project copy. If the client lacks approval forms, use the interactive `shipwise fix --patch change.diff --finding ID` command.
5. **Report the result.** Include the build, test and re-scan statuses, the findings fixed, new findings, and skipped checks. If verification fails, leave the patch unapplied and report the reason. If the user authorized proof only and then wants to apply, request approval with `keep:true` for the same diff.

## Rules

- Never call `verify_fix` with `keep:true` unless the user asked Shipwise to apply the change.
- Never claim a fix is verified when tests did not run. A project without tests is `not proven`; say "not verified: no tests".
- `not_checked` is never a pass.
- Never say the code is now "100% secure".
