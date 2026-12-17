---
name: shipwise-audit
description: Full Shipwise audit of this project - detect the stack, scan, map to OWASP Top 10, fix the worst problems with proof, re-scan, and report before → after. Use when the user asks to audit, harden or check the whole project.
---

# Shipwise audit

Shipwise runs offline through its MCP server (`shipwise mcp`). Every check result is `pass`, `fail` or `not_checked`. **`not_checked` is never a pass**: a check that did not run proves nothing.

## Steps

1. **Detect.** Call `detect_stack` with the project path. Tell the user the languages and frameworks found.
2. **Before.** Call `scan` once. Keep the score, counts and top root causes. Use each representative finding ID with `explain_finding` when you need its location, risk and suggested fix. If the user asks for every finding or skipped check and the summary reports omissions, use `shipwise scan --format json --output <report> <project>` and read the required entries.
3. **OWASP view.** Call `security_checklist`. Note which items fail, pass and are `not_checked`.
4. **Choose what to fix.** Start with critical and high findings. Ask the user before you change anything; list what you plan to fix.
5. **Fix one root cause at a time** with `shipwise-fix`. Pass the finding IDs addressed by a single patch to `verify_fix`. If missing tests block proof, use `shipwise-test` after discussing test generation with the user.
6. **Re-scan.** Call `scan` again: this is the "after".
7. **Report** in exactly this shape:

   ```
   ## Shipwise audit: <project>
   Score (known checks passing)   before → after
   <area>                         N/100 → N/100   (one line per area)

   ### Findings
   For each finding reported in detail:
   - Problem: <title> (<severity>, <file:line>)
   - Risk: <risk>
   - Solution: <solution>
   - Status: fixed and verified | not fixed (why) | needs manual work
   - Diff: <the change you made, if any>

   ### Not checked
   <each not_checked check and its reason; these areas are unverified>

   ### Manual items
   <things you could not or should not change automatically>
   ```

## Rules

- Never say the project is "100% secure", "secure" or "unhackable". The score is the share of known checks passing, nothing more.
- Always list `not_checked` items and what was not verified. Do not hide them to make the report look better.
- Never keep a fix you could not verify. Prove each one with `verify_fix` (`keep:false`) and apply it only after the user agrees; see `shipwise-fix`.
- User code stays on this machine: do not paste it into other services.
