# Fixture: python-flask (deliberately vulnerable)

A tiny Flask app with known problems. **Test data only; do not deploy.** The token in `settings.py`
is fake: it was made up for these tests and belongs to no account.

## Expected detection
- languages: `python` · frameworks: `flask`

## Findings it must produce
Asserted by `e2e/scan_test.go` (table `fixtures`, keep both in step). More findings are allowed (new
advisories appear over time); these must always be there when the tool ran.

| Tool | Category | File | Match |
|---|---|---|---|
| `gitleaks` | `secret` | `settings.py` | rule `gitlab-pat` (fake token `glpat-Q7f…`) |
| `osv-scanner` | `dependency` | `requirements.txt` | title contains `flask@0.12.2` (e.g. PYSEC-2018-66) |
| `semgrep` | `security` | `app.py` | SQL injection: request value `%`-formatted into `cursor.execute` (`/users`) |
| `ruff` | `security` | `app.py` | rule `S608` (SQL built from a formatted string) |
| `ruff` | `security` | `settings.py` | rule `S105` (hard-coded password-like constant) |
