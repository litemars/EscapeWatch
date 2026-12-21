.PHONY: build test vet fmt run crosscompile release-check release-snapshot inventory examples clean

# Build the portable, statically linked binary (CGO disabled).
build:
	CGO_ENABLED=0 go build -trimpath -o dist/escapewatch ./cmd/escapewatch
	@echo "Binary available at dist/escapewatch"

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal

run:
	go run ./cmd/escapewatch

# Cross-compile the static release binaries locally (no goreleaser needed).
crosscompile:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/escapewatch_linux_amd64 ./cmd/escapewatch
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dist/escapewatch_linux_arm64 ./cmd/escapewatch
	@echo "Binaries available under dist/"

# Validate the GoReleaser config (requires goreleaser).
release-check:
	goreleaser check

# Build a full local release into dist/ without publishing (requires goreleaser).
release-snapshot:
	goreleaser release --snapshot --clean --skip=sign,sbom

# Regenerate the check inventory (schemas/check-catalog.json + docs/check-inventory.md)
# from the live Go check registry.
inventory:
	go run ./cmd/gen-inventory

# Regenerate the example reports (examples/*) from a fixed synthetic scenario
# rendered through the real formatters.
examples:
	go run ./cmd/gen-examples

clean:
	rm -rf dist/
