# Shipwise developer targets. CI (.github/workflows/ci.yml) runs the same commands.
GO ?= go
BIN := bin/shipwise

.PHONY: build test e2e lint self-scan install-test browser-smoke clean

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

install-test:
	sh scripts/test-install.sh

# Loads the generated HTML (scan report, registry) in headless Chromium; see e2e/browser/README.md.
browser-smoke:
	sh scripts/browser-smoke.sh

clean:
	rm -rf bin
