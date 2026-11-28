# imux-relay build tooling.
GO ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test lint ci

build: ## Build bin/imux-relay
	$(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/imux-relay ./cmd/imux-relay

test: ## Unit tests with the race detector
	$(GO) test -race -count=1 ./...

lint: ## Lint and vet as CI does, for Linux, macOS and Windows
	for os in linux darwin windows; do GOOS=$$os $(GO) vet ./... && GOOS=$$os golangci-lint run ./... || exit 1; done

ci: lint test build ## Every check CI runs: run it before a push
