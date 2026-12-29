VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG     := github.com/CoxxA/iptv-bridge/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)

.PHONY: build build-headless universal test vet lint docker clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/iptv-bridge ./cmd/iptv-bridge

build-headless:
	CGO_ENABLED=0 go build -trimpath -tags no_webui -ldflags "$(LDFLAGS)" -o dist/iptv-bridge-headless ./cmd/iptv-bridge

universal:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/iptv-bridge-darwin-arm64 ./cmd/iptv-bridge
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/iptv-bridge-darwin-amd64 ./cmd/iptv-bridge
	lipo -create -output dist/iptv-bridge-darwin-universal dist/iptv-bridge-darwin-arm64 dist/iptv-bridge-darwin-amd64

test:
	go test -race -v ./...

vet:
	go vet ./...

lint: vet
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run ./...; else echo "golangci-lint not installed, ran go vet"; fi

docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t ghcr.io/coxxa/iptv-bridge:latest .

clean:
	rm -rf dist
