package checks

import (
	"strings"

	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

// envValue returns the value of an environment variable of the scanning process,
// read from /proc/self/environ. Empty if unset or unavailable.
func envValue(src evidence.Source, key string) string {
	environ, ok := src.ReadFile("/proc/self/environ")
	if !ok {
		return ""
	}
	prefix := key + "="
	for _, pair := range strings.Split(environ, "\x00") {
		if strings.HasPrefix(pair, prefix) {
			return pair[len(prefix):]
		}
	}
	return ""
}

// kubeconfigMarkers indicate a kubeconfig that actually carries credentials.
var kubeconfigMarkers = []string{
	"client-certificate-data:", "client-key-data:", "token:", "exec:", "auth-provider:",
}

// KubeconfigCheck reports mounted kubeconfig files that carry credentials
// (EW-K8S-004). It reads a candidate file only to confirm credential markers and
// reports the path, never the contents. Local read only.
type KubeconfigCheck struct{}

func (KubeconfigCheck) ID() string                     { return "EW-K8S-004" }
func (KubeconfigCheck) Name() string                   { return "k8s-kubeconfig" }
func (KubeconfigCheck) Category() findings.Category    { return findings.CatKubernetes }
func (KubeconfigCheck) Access() evidence.AccessProfile { return evidence.LocalOnly }

func (c KubeconfigCheck) Evaluate(ctx Context) []findings.Finding {
	paths := []string{
		envValue(ctx.Src, "KUBECONFIG"),
		"/root/.kube/config",
		"/etc/kubernetes/admin.conf",
		"/etc/kubernetes/kubelet.conf",
	}
	seen := map[string]bool{}
	var out []findings.Finding
	for _, p := range paths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		content, ok := ctx.Src.ReadFile(p)
		if !ok || !containsAny(content, kubeconfigMarkers) {
			continue
		}
		out = append(out, findings.Finding{
			ID:           "EW-K8S-004",
			Title:        "Kubeconfig file with credentials found: " + p,
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatKubernetes,
			Evidence:     "Credential-bearing kubeconfig at " + p + " (contents not shown)",
			WhyItMatters: "A kubeconfig may carry cluster credentials granting broad, even cluster-admin, API access from inside the workload.",
			Remediation:  "Do not mount kubeconfig files into workloads; use a scoped ServiceAccount token instead.",
		})
	}
	return out
}
