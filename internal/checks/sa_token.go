package checks

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

const (
	saTokenPath     = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	saNamespacePath = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
)

// ServiceAccountTokenCheck reports a mounted Kubernetes ServiceAccount token.
// It decodes the JWT locally to summarize identity but never prints the token
// value or raw claims. This is the "Kubernetes-safe" slice check: it performs
// no network calls (local read only).
type ServiceAccountTokenCheck struct{}

func (ServiceAccountTokenCheck) ID() string                     { return "EW-K8S-001" }
func (ServiceAccountTokenCheck) Name() string                   { return "k8s-service-account-token" }
func (ServiceAccountTokenCheck) Category() findings.Category    { return findings.CatKubernetes }
func (ServiceAccountTokenCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c ServiceAccountTokenCheck) Evaluate(ctx Context) []findings.Finding {
	if !ctx.Env.IsKubernetes {
		// Not applicable outside Kubernetes; emit nothing.
		return nil
	}
	token, ok := ctx.Src.ReadFile(saTokenPath)
	if !ok {
		return nil
	}

	subject := "unknown"
	issuer := "unknown"
	if claims := decodeJWTClaims(token); claims != nil {
		if s, ok := claims["sub"].(string); ok && s != "" {
			subject = s
		}
		if s, ok := claims["iss"].(string); ok && s != "" {
			issuer = s
		}
	}
	namespace := "unknown"
	if ns, ok := ctx.Src.ReadFile(saNamespacePath); ok {
		if ns = strings.TrimSpace(ns); ns != "" {
			namespace = ns
		}
	}

	// Evidence is redacted: identity summary only, never the token value.
	ev := fmt.Sprintf(
		"ServiceAccount token mounted at %s (namespace=%s, subject=%s, issuer=%s); token value redacted",
		saTokenPath, namespace, subject, issuer,
	)
	return []findings.Finding{{
		ID:           "EW-K8S-001",
		Title:        "Kubernetes ServiceAccount token mounted",
		Severity:     findings.SevMedium,
		Confidence:   findings.ConfHigh,
		Category:     findings.CatKubernetes,
		Evidence:     ev,
		WhyItMatters: "A mounted ServiceAccount token grants the pod the account's API identity; if the account is over-permissioned it widens the workload-to-cluster boundary.",
		Remediation:  "Set automountServiceAccountToken: false where the workload does not call the API, and scope the account's RBAC to least privilege.",
		References:   []string{"https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/"},
	}}
}

// decodeJWTClaims decodes a JWT payload without verification, for local
// identity inspection only. Returns nil if the token is not a decodable JWT.
func decodeJWTClaims(token string) map[string]any {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil
	}
	return claims
}
