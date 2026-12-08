# Scanner test fixtures

Every secret here is FAKE: generated for these tests, never valid anywhere.

| File | Source |
|---|---|
| `gitleaks.json` | Real output of pinned gitleaks 8.30.1 (`dir --report-format json --redact`) on a throwaway project with fake tokens; absolute paths rewritten to `/work/proj`. |
| `osv.json` | Built from the documented osv-scanner v2.7.1 JSON schema (`docs/output.md`) with real advisory IDs, plus one fixture-only advisory (`OSV-TEST-NOFIX-1`) for the ungrouped, no-fix, no-severity path. To be replaced by a real recording (see issue #4). |
