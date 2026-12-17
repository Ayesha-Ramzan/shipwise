# Shipwise developer targets. CI (.github/workflows/ci.yml) runs the same commands.
GO ?= go
BIN := bin/shipwise

.PHONY: build test e2e lint self-scan install-test release-snapshot clean

build:
	$(GO) build -o $(BIN) ./cmd/shipwise

test:
	$(GO) test ./...

# Builds the binary and scans testdata/fixtures; downloads pinned tools on first run (network).
# SHIPWISE_E2E_REQUIRE_TOOLS=gitleaks,osv-scanner (or "all") makes those tools failing to run an error.
e2e:
	$(GO) test -tags e2e -count=1 -v ./e2e/...

lint:
	@unformatted="$$(gofmt -l .)"; if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi
	$(GO) vet ./...
	$(GO) vet -tags e2e ./e2e/...
	python3 scripts/gen-guard-unicode.py --check

# Scans this repository except testdata/fixtures (deliberately vulnerable); see scripts/self-scan.sh.
self-scan:
	bash scripts/self-scan.sh

# install.sh against a fake local release: verified install and every refusal (no network).
install-test:
	sh scripts/test-install.sh

# Builds every release archive into dist/ without signing or publishing (needs goreleaser on PATH).
release-snapshot:
	goreleaser release --snapshot --clean --skip=sign,publish

clean:
	rm -rf bin dist
