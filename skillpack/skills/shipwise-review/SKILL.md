---
name: shipwise-review
description: Review the current git changes with Shipwise - scan the project and report only the findings in changed files, plus what was not checked. Use before committing or opening a pull request.
---

# Shipwise review (current diff)

## Steps

1. Run `shipwise review --base HEAD --format json <project>` for staged and unstaged changes. Use the user's requested base when reviewing a branch. Review scopes findings to added or modified lines in tracked files and uses the project for context.
2. Report the findings on those lines, worst first, with severity, location, risk and suggested fix. Include each skipped check and reason from the review report.
3. Use `shipwise-fix` when the user wants a repair. Request approval before changing files.

`not_checked` is never a pass. A review covers changed tracked lines. Use a full scan when the user wants project-wide coverage.
