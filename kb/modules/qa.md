---
type: module
owner: qa
updated: 2026-12-09
---

# Module: qa

## Code map
<!-- one line per main file: path — what it does. Keep current in every PR. -->
(empty: nothing built yet)

## Public interfaces

## Verify
```bash
gofmt -l . | (! grep .)
go vet ./...
go test ./...
```

## Gotchas
