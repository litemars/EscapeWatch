.PHONY: install clean build-binary run run-json run-sarif test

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

sample-outputs:
	PYTHONPATH=src python3 -m escapewatch.cli --format json --output examples/sample_report.json
	PYTHONPATH=src python3 -m escapewatch.cli --format sarif --output examples/sample_report.sarif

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
