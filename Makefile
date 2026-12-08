# Shipwise developer targets. CI (.github/workflows/ci.yml) runs the same commands.
GO ?= go
BIN := bin/shipwise

.PHONY: build test e2e lint self-scan clean

build:
	$(GO) build -o $(BIN) ./cmd/shipwise

test:
	$(GO) test ./...

# Builds the binary and scans testdata/fixtures; downloads pinned tools on first run (network).
# SHIPWISE_E2E_REQUIRE_TOOLS=1 makes a tool that is unregistered or not_checked a failure.
e2e:
	$(GO) test -tags e2e -count=1 -v ./e2e/...

lint:
	@unformatted="$$(gofmt -l .)"; if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi
	$(GO) vet ./...
	$(GO) vet -tags e2e ./e2e/...

# Scans this repository except testdata/fixtures (deliberately vulnerable); see scripts/self-scan.sh.
self-scan:
	bash scripts/self-scan.sh

clean:
	rm -rf bin
