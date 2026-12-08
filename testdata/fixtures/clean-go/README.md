# Fixture: clean-go (must stay clean)

A tiny Go command with no dependencies, no secrets and no known problems.

## Expected detection
- languages: `go`

## Findings it must produce
**None.** `e2e/scan_test.go` fails on any finding and on any check with status `fail`. Checks may
be `pass` or `not_checked` (with a reason), never `fail`.

The `go` directive matches the repository's Go version. osv-scanner also checks the Go standard
library of that version, so if a stdlib advisory is published for it, bump the directive to a fixed
release instead of accepting the finding.
