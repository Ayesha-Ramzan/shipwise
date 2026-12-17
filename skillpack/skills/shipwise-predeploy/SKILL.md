---
name: shipwise-predeploy
description: Pre-deploy checklist with Shipwise - scan, OWASP checklist, and the manual deploy items no scanner can verify. Use before the user deploys or releases.
---

# Shipwise pre-deploy checklist

## Steps

1. Call `scan` with the project path, then `security_checklist`. Read the summary counts and root causes, and use `explain_finding` for blocker details. Use a full CLI report when omissions hide blockers or coverage gaps.
2. **Blockers:** any critical or high finding, and any leaked secret. Recommend not deploying until they are fixed (use `shipwise-fix`).
3. **Not checked:** list every `not_checked` check and OWASP item. These areas are unverified for this release.
4. **Manual items.** Shipwise cannot verify these yet; ask the user to confirm each one and mark it `manual` in the report, never `pass`:
   - production secrets come from the environment or a secret store, not from the repository;
   - debug mode and verbose error pages are off in production;
   - HTTPS is enforced; security headers (CSP, HSTS, X-Content-Type-Options) are set;
   - every route that changes data requires authentication and checks authorization;
   - database migrations are reviewed and backups exist;
   - dependencies are locked (lockfile committed) and the build is reproducible.
5. If the user supplies the health URL of an already-running local service, run `shipwise health --format json <url>` and report the HTTP result.
6. **Report:** blockers, then findings by severity, then not checked, then the manual list with the user's answers.

## Rules

- Never say the release is "secure" or "100% secure". Say which checks passed, which failed and which were not checked.
- `not_checked` and `manual` are never a pass.
