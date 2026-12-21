.PHONY: install clean build-binary run run-json run-sarif test inventory sample-outputs go-build go-test go-vet go-run

install:
	pip3 install .

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

run:
	PYTHONPATH=src python3 -m escapewatch.cli

run-json:
	PYTHONPATH=src python3 -m escapewatch.cli --format json

run-sarif:
	PYTHONPATH=src python3 -m escapewatch.cli --format sarif

run-compact:
	PYTHONPATH=src python3 -m escapewatch.cli --format compact

run-ci:
	PYTHONPATH=src python3 -m escapewatch.cli --ci --fail-on high --format json

# Regenerate the baseline check inventory (Phase 0 / M1 catalog) from the
# live check registry.
inventory:
	PYTHONPATH=src python3 tools/build_inventory.py

# Regenerate the example reports from a fixed, representative scenario so they
# stay current with the schema on any platform (a real scan only produces
# findings inside a Linux container).
sample-outputs:
	PYTHONPATH=src python3 tools/build_examples.py

# --- Go implementation (migration target; see docs/go-migration.md) ---

# Build the portable, statically linked Go binary (CGO disabled).
go-build:
	CGO_ENABLED=0 go build -trimpath -o dist/escapewatch ./cmd/escapewatch
	@echo "Binary available at dist/escapewatch"

go-test:
	go test ./...

go-vet:
	go vet ./...

go-run:
	go run ./cmd/escapewatch

# Cross-compile the static release binaries locally (no goreleaser needed).
go-crosscompile:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/escapewatch_linux_amd64 ./cmd/escapewatch
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dist/escapewatch_linux_arm64 ./cmd/escapewatch
	@echo "Binaries available under dist/"

# Validate the GoReleaser config (requires goreleaser).
go-release-check:
	goreleaser check

# Build a full local release into dist/ without publishing (requires goreleaser).
go-release-snapshot:
	goreleaser release --snapshot --clean --skip=sign,sbom

# --- Python reference implementation ---

build-binary:
	pip3 install pyinstaller
	python3 -m PyInstaller --onefile \
		--paths src \
		--name escapewatch \
		--distpath dist/ \
		src/escapewatch/cli.py
	@echo "Binary available at dist/escapewatch"

clean:
	rm -rf build/ dist/ *.egg-info src/*.egg-info escapewatch.spec
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	find . -type f -name "*.pyo" -delete
