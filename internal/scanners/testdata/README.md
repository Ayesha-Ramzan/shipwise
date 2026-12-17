# Scanner test fixtures

Every secret here is FAKE: generated for these tests, never valid anywhere. Absolute paths in
recordings are rewritten to `/work/proj`.

| File | Source |
|---|---|
| `gitleaks.json` | Real output of pinned gitleaks 8.30.1 (`dir --report-format json --redact`) on a throwaway project with fake tokens. |
| `osv.json` | Built from the documented osv-scanner v2.7.1 JSON schema (`docs/output.md`) with real advisory IDs, plus one fixture-only advisory (`OSV-TEST-NOFIX-1`) for the ungrouped, no-fix, no-severity path. To be replaced by a real recording (see issue #4). |
| `osv-lodash.json` | osv-scanner v2.7.1 JSON shape for `lodash@4.17.15` with the real records of its five GHSAs (ranges, fixed versions, `max_severity` from osv.dev), used to test grouping and the lowest full fix (4.18.0). |
| `osv-db/npm/*.json` | The ten real lodash advisories, copied unchanged from the OSV npm database (`osv-scalibr/npm/all.zip`, 2026-12-09). Includes GHSA-f23m-r3pf-42rh (introduced 4.17.23, fixed 4.18.1), which makes 4.18.0 a vulnerable upgrade target (#37). GitHub Advisory Database content, CC-BY 4.0. |
| `guard-semgrep.json` | Real output of semgrep 1.188.0 (`scan --config <guard rules> --json --metrics=off --max-target-bytes=0 <files>`) with the Guard rule pack on copies of `testdata/guard/exfil-ssh` and `shell-exec` plus one syntax-broken file; paths rewritten to `/work/proj`. After recording, the `shipwise-id` metadata was renamed by hand (`guard/cap-*` → `guard/capability-*`, `guard/exfil-credentials` → `guard/exfil-credential-to-network`, #43) to match the YAML pack; nothing else changed. |
| `ruff.json` | Real output of pinned ruff 0.17.6 (`check --output-format json --no-cache --exit-zero --extend-select S,B`), including two `invalid-syntax` diagnostics. |
| `biome-report.json` | Real output of pinned biome 2.6.10 (`lint --reporter=json --max-diagnostics=none`, run from the project root, so paths are relative), including `parse` diagnostics. |
| `semgrep.json` | Built from the shape of semgrep's own e2e snapshots (`cli/tests/default/e2e*/snapshots/**/results.json`, v1.188.0) with p/default-style metadata (cwe/owasp as list and as string). Semgrep has no verifiable binary to record with; see `semgrep.go`. |
