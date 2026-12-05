VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG     := github.com/hostwall/hostwall/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)

.PHONY: build test vet lint vuln check run clean

build: ## Build the hostwall binary into ./bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/hostwall ./cmd/hostwall

test: ## Run tests with the race detector
	go test -race ./...

vet:
	go vet ./...

lint: ## Requires golangci-lint
	golangci-lint run

vuln: ## Requires govulncheck
	govulncheck ./...

check: vet test ## Everything CI runs (except lint and vuln)

run: build
	./bin/hostwall run

clean:
	rm -rf bin dist
