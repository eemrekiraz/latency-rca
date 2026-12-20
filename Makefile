VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GOFLAGS := -trimpath
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN := bin/latency-rca

.PHONY: all generate build test vet deb clean lab-up lab-eval

all: build

generate:
	cd internal/probe && go generate ./...

build: generate
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/latency-rca

test:
	go test ./...

vet:
	go vet ./...

# Needs nfpm (go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest)
deb: build
	mkdir -p dist
	VERSION=$(patsubst v%,%,$(VERSION)) nfpm package --packager deb --config packaging/nfpm.yaml --target dist/

lab-up:
	cd lab && docker compose up -d --build

lab-eval: build
	cd lab && sudo python3 run_scenarios.py --tool $(abspath $(BIN))

clean:
	rm -rf bin dist
