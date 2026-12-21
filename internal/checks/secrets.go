package checks

import (
	"strings"

	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

// sensitiveKeywords flag an environment-variable name as likely holding a
// secret. Keywords containing "_" match as a substring; the rest must match a
// whole token (split on non-alphanumeric), mirroring the Python reference.
var sensitiveKeywords = []string{
	"password", "passwd", "secret", "token", "api_key", "apikey",
	"access_key", "private_key", "aws_secret", "credential",
	"database_url", "db_pass", "connection_string", "jwt",
	"encryption_key", "signing_key", "client_secret",
}

// isSensitiveKey reports whether an env-var name suggests sensitive content.
func isSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	tokenSet := map[string]bool{}
	for _, t := range strings.FieldsFunc(lower, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	}) {
		tokenSet[t] = true
	}
	for _, kw := range sensitiveKeywords {
		if strings.Contains(kw, "_") {
			if strings.Contains(lower, kw) {
				return true
			}
		} else if tokenSet[kw] {
			return true
		}
	}
	return false
}

// sensitiveEnvKeys parses a NUL-separated environ blob and returns the names of
// variables with a sensitive key and a non-empty value. Values are never
// returned, so no secret material leaves the check.
func sensitiveEnvKeys(environ string) []string {
	var keys []string
	for _, pair := range strings.Split(environ, "\x00") {
		eq := strings.IndexByte(pair, '=')
		if eq <= 0 {
			continue
		}
		key, val := pair[:eq], pair[eq+1:]
		if val != "" && isSensitiveKey(key) {
			keys = append(keys, key)
		}
	}
	return keys
}

// EnvironmentSecretsCheck reports sensitive-looking environment variables of the
// scanning process (EW-SECRET-001), read from /proc/self/environ. Only key names
// are reported; values are never emitted.
type EnvironmentSecretsCheck struct{}

func (EnvironmentSecretsCheck) ID() string                     { return "EW-SECRET-001" }
func (EnvironmentSecretsCheck) Name() string                   { return "env-secrets" }
func (EnvironmentSecretsCheck) Category() findings.Category    { return findings.CatSecrets }
func (EnvironmentSecretsCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c EnvironmentSecretsCheck) Evaluate(ctx Context) []findings.Finding {
	environ, ok := ctx.Src.ReadFile("/proc/self/environ")
	if !ok {
		return nil
	}
	keys := sensitiveEnvKeys(environ)
	if len(keys) == 0 {
		return nil
	}
	shown := keys
	if len(shown) > 20 {
		shown = shown[:20]
	}
	return []findings.Finding{{
		ID:           "EW-SECRET-001",
		Title:        "Sensitive environment variables detected",
		Severity:     findings.SevMedium,
		Confidence:   findings.ConfMedium,
		Category:     findings.CatSecrets,
		Evidence:     "Sensitive env var names: " + strings.Join(shown, "; "),
		WhyItMatters: "Secrets in environment variables are visible to every process in the container and can leak through logs or debug endpoints.",
		Remediation:  "Use mounted secret files or a secrets manager instead of environment variables for sensitive data.",
		References:   []string{"https://kubernetes.io/docs/concepts/configuration/secret/"},
	}}
}

// secretPaths are well-known credential files/directories worth flagging if
// readable from inside the workload.
var secretPaths = []string{
	"/etc/kubernetes/pki",
	"/etc/ssl/private",
	"/root/.ssh",
	"/root/.aws/credentials",
	"/root/.docker/config.json",
	"/root/.kube/config",
}

// secretPathAccessible reports whether a secret path is present and readable,
// using existence/listing/readability metadata only — it never reads the file
// contents.
func secretPathAccessible(src evidence.Source, sp string) bool {
	if !src.Exists(sp) {
		return false
	}
	if names, ok := src.ListDir(sp); ok {
		for i, n := range names {
			if i >= 20 {
				break
			}
			if src.IsReadable(sp + "/" + n) {
				return true
			}
		}
		return false
	}
	return src.IsReadable(sp)
}

// MountedSecretsCheck reports accessible mounted secret files/directories
// (EW-SECRET-002). Metadata only; no secret contents are read.
type MountedSecretsCheck struct{}

func (MountedSecretsCheck) ID() string                     { return "EW-SECRET-002" }
func (MountedSecretsCheck) Name() string                   { return "mounted-secrets" }
func (MountedSecretsCheck) Category() findings.Category    { return findings.CatSecrets }
func (MountedSecretsCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c MountedSecretsCheck) Evaluate(ctx Context) []findings.Finding {
	var found []string
	for _, sp := range secretPaths {
		if secretPathAccessible(ctx.Src, sp) {
			found = append(found, sp)
		}
	}
	if len(found) == 0 {
		return nil
	}
	return []findings.Finding{{
		ID:           "EW-SECRET-002",
		Title:        "Secret files/directories accessible",
		Severity:     findings.SevMedium,
		Confidence:   findings.ConfMedium,
		Category:     findings.CatSecrets,
		Evidence:     "Accessible secret paths: " + strings.Join(found, ", "),
		WhyItMatters: "Readable mounted secret files may hold credentials, certificates, or tokens that enable lateral movement.",
		Remediation:  "Minimize mounted secrets and prefer projected volumes with expiry.",
	}}
}

// ProcessEnvironCheck reports secrets visible in other processes' environments
// (EW-SECRET-003), e.g. via a shared PID namespace. Only PIDs are reported.
type ProcessEnvironCheck struct{}

func (ProcessEnvironCheck) ID() string                     { return "EW-SECRET-003" }
func (ProcessEnvironCheck) Name() string                   { return "proc-environ-secrets" }
func (ProcessEnvironCheck) Category() findings.Category    { return findings.CatSecrets }
func (ProcessEnvironCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c ProcessEnvironCheck) Evaluate(ctx Context) []findings.Finding {
	var exposed []string
	scanned := 0
	for _, pid := range listPIDs(ctx.Src) {
		if pid == "1" {
			continue
		}
		scanned++
		if content, ok := ctx.Src.ReadFile("/proc/" + pid + "/environ"); ok {
			if len(sensitiveEnvKeys(content)) > 0 {
				exposed = append(exposed, pid)
			}
		}
		if len(exposed) >= 5 || scanned >= 20 {
			break
		}
	}
	if len(exposed) == 0 {
		return nil
	}
	shown := exposed
	if len(shown) > 10 {
		shown = shown[:10]
	}
	return []findings.Finding{{
		ID:           "EW-SECRET-003",
		Title:        "Secrets visible in other process environments",
		Severity:     findings.SevMedium,
		Confidence:   findings.ConfLow,
		Category:     findings.CatSecrets,
		Evidence:     "PIDs with sensitive env vars: " + strings.Join(shown, ", "),
		WhyItMatters: "Reading other processes' environments can leak secrets from sidecar or init containers when the PID namespace is shared.",
		Remediation:  "Do not share the host/other PID namespaces and prefer file-based secrets over environment variables.",
	}}
}
