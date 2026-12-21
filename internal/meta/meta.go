// Package meta holds build-independent version constants shared across the
// EscapeWatch Go implementation. These are kept in step with the Python
// reference implementation (src/escapewatch/__init__.py) during migration.
package meta

const (
	// Version is the EscapeWatch application version.
	Version = "0.3.0"

	// SchemaVersion versions the machine-readable report/finding contract.
	// It is emitted as schema_version (JSON) and schemaVersion (SARIF) and is
	// bumped independently of Version when the finding contract changes.
	// See docs/evidence-model.md and schemas/report.schema.json.
	SchemaVersion = "1.0.0"
)
