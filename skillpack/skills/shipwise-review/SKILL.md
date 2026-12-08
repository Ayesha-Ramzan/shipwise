---
name: shipwise-review
description: Review the current git changes with Shipwise - scan the project and report only the findings in changed files, plus what was not checked. Use before committing or opening a pull request.
---

# Shipwise review (current diff)

## Steps

1. **Changed files.** Run `git diff --name-only HEAD` (and `git diff --name-only --cached` for staged files). If nothing changed, say so and stop.
2. **Scan.** Call `scan` with the project path. Shipwise scans the whole project; keep only findings whose `location.file` is one of the changed files.
3. **Explain** each remaining finding with `explain_finding` when the user wants detail.
4. **Report:**
   - findings in changed files, worst first: problem, risk, solution, `file:line`;
   - findings elsewhere: only a count ("N older findings outside this diff");
   - `not_checked` checks with reasons: the diff is **not** verified in those areas.
5. Offer to fix findings with the `shipwise-fix` skill. Do not change files without the user's approval.

## Rules

- A clean review means "no known check found a problem in these files", never "this change is secure".
- `not_checked` is never a pass; always list it.
