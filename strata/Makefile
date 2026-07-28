.PHONY: build build-all test smoke clean

VERSION ?= v0.0.1
LDFLAGS := -s -w -X main.version=$(VERSION)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/strata ./cmd/strata

build-all:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/strata-linux-amd64 ./cmd/strata
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/strata-linux-arm64 ./cmd/strata
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/strata-darwin-arm64 ./cmd/strata

test:
	go test ./...

smoke: build
	./bin/strata version
	./bin/strata preflight
	./bin/strata collect --quick --output /tmp/strata-smoke --target ./internal
	@echo "--- 证据包 ---"
	@ls -la /tmp/strata-smoke/
	@echo "--- .efu 头20行 ---"
	@head -20 /tmp/strata-smoke/index.efu 2>/dev/null || true
	@echo "--- index.jsonl 前3条 ---"
	@head -3 /tmp/strata-smoke/index.jsonl 2>/dev/null || true

clean:
	rm -rf bin/ /tmp/strata-smoke
