# Fixture: node-express (deliberately vulnerable)

A tiny Express app with known problems. **Test data only; do not deploy.** The credential in
`config.js` is fake: it was made up for these tests and belongs to no account.

## Expected detection
- languages: `javascript` · frameworks: `express`

## Findings it must produce
Asserted by `e2e/scan_test.go` (table `fixtures`, keep both in step). More findings are allowed (new
advisories appear over time); these must always be there when the tool ran.

| Tool | Category | File | Match |
|---|---|---|---|
| `gitleaks` | `secret` | `config.js` | rule `aws-access-token` (fake key ID `AKIAZ7Q…`) |
| `osv-scanner` | `dependency` | `package-lock.json` | title contains `lodash@4.17.15` (e.g. GHSA-p6mc-m468-83gw, prototype pollution) |
| `semgrep` | `security` | `app.js` | SQL injection: `req.query.name` concatenated into SQL (`GET /users`) |

`express` is pinned to 4.21.2, which had no advisory when this fixture was written; the lockfile
lists only the two direct dependencies so osv-scanner has a lockfile to read.
