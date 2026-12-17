# Static field check for issue #59

Three public application snapshots were selected because their authors describe using v0, Lovable,
or other coding assistants. The samples are anonymized. Shipwise read extracted source archives
with `scan --offline --timeout 35s --format json`. This exercise used the local scanner and advisory
cache. It did not install app dependencies, start app servers, send requests to deployments, or
generate tests.

| Sample | Checks completed | Skipped | Findings | Elapsed |
|---|---:|---:|---:|---:|
| A · Next.js email demo | 8 | 5 | 48 | 32.7 s |
| B · Vite storefront demo | 7 | 5 | 55 | 35.0 s |
| C · Next.js static task manager | 6 | 6 | 215 | 35.1 s |

- The scan surfaced dependency advisories in A and lint findings across all three samples.
  Finding totals include style and accessibility diagnostics.
- All three reported three Biome unknown at-rule diagnostics for valid Tailwind v3 directives.
  Source review confirmed the directives and the declared Tailwind dependency. This is a
  reproducible lint false positive. Other lint diagnostics were not individually adjudicated.
- OSV hit the 35-second per-scanner limit in B and C. The reports recorded the coverage as skipped.
  History, remote registry checks, and Semgrep’s registry rules also did not run in these archive
  scans. Route-to-client matching could not establish coverage for all samples.
- The planted regression cases in `testdata/fixtures/vibe-nextjs-supabase` and the baseline CLI tests
  provide known outcomes for verification. The field sample measures observed behaviour on
  additional source trees and cannot establish how many genuine issues went undetected.

## Follow-up on the same snapshots

| Sample | Elapsed before | Elapsed after | Dependency check | Tailwind at-rule diagnostics |
|---|---:|---:|---|---:|
| A | 32.7 s | 4.4 s | Completed with findings | 0 |
| B | 35.0 s | 4.2 s | Completed with findings | 0 |
| C | 35.1 s | 5.1 s | Completed with findings | 0 |

The OSV fast path now reuses its filtered archive for upgrade lookup, retaining every advisory
for each listed package. This removes repeated full npm advisory archive reads. The Biome wrapper
suppresses the legacy Tailwind diagnostic for a recognized directive in a stylesheet within a
project declaring Tailwind v3. Unrecognized directives still appear in the findings.
