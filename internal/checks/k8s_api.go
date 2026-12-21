package checks

import (
	"sort"
	"strconv"
	"strings"

	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
	"github.com/litemars/escapewatch/internal/kube"
)

const unit42K8s = "https://unit42.paloaltonetworks.com/modern-kubernetes-threats/"

// KubeAPIReachabilityCheck reports that the Kubernetes API server is reachable
// (EW-K8S-003). It performs a TCP reachability probe only. Active mode.
type KubeAPIReachabilityCheck struct{}

func (KubeAPIReachabilityCheck) ID() string                  { return "EW-K8S-003" }
func (KubeAPIReachabilityCheck) Name() string                { return "k8s-api-reachability" }
func (KubeAPIReachabilityCheck) Category() findings.Category { return findings.CatKubernetes }
func (KubeAPIReachabilityCheck) Access() evidence.AccessProfile {
	return evidence.AccessProfile{LocalReads: true, KubernetesReads: true}
}

func (c KubeAPIReachabilityCheck) Evaluate(ctx Context) []findings.Finding {
	if ctx.Prober == nil {
		return nil
	}
	host := envValue(ctx.Src, "KUBERNETES_SERVICE_HOST")
	if host == "" {
		return nil
	}
	port := envValue(ctx.Src, "KUBERNETES_SERVICE_PORT")
	if port == "" {
		port = "443"
	}
	p := 443
	if n, err := strconv.Atoi(port); err == nil {
		p = n
	}
	if !ctx.Prober.TCPReachable(host, p) {
		return nil
	}
	return []findings.Finding{{
		ID:           "EW-K8S-003",
		Title:        "Kubernetes API server reachable",
		Severity:     findings.SevInfo,
		Confidence:   findings.ConfHigh,
		Category:     findings.CatKubernetes,
		Evidence:     "API server at " + host + ":" + port + " is reachable",
		WhyItMatters: "API reachability plus a mounted ServiceAccount token means the workload can call the Kubernetes API; its blast radius depends on the account's RBAC.",
		Remediation:  "Restrict API access from workloads that do not need it with a NetworkPolicy.",
	}}
}

// RBAC verb/resource sets, mirroring the Python reference.
var (
	highlySensitiveResources = toSet([]string{
		"secrets", "pods", "pods/exec", "pods/attach", "pods/ephemeralcontainers",
		"deployments", "daemonsets", "statefulsets", "clusterrolebindings",
		"rolebindings", "clusterroles", "roles", "serviceaccounts", "nodes",
		"nodes/proxy",
	})
	readDangerousResources = toSet([]string{"nodes/proxy"})
	writeVerbs             = toSet([]string{"create", "update", "patch", "delete", "deletecollection", "*"})
	readVerbs              = toSet([]string{"get", "list", "watch", "*"})
)

// SelfSubjectRulesReviewCheck enumerates the ServiceAccount's effective RBAC via
// SelfSubjectRulesReview and confirms high-impact candidates with
// SelfSubjectAccessReview before reporting (EW-K8S-005/006/008 and the
// EW-K8S-005-* variants). Both are non-persistent authorization queries — the
// check never performs the protected operation. Active mode.
type SelfSubjectRulesReviewCheck struct{}

func (SelfSubjectRulesReviewCheck) ID() string                  { return "EW-K8S-005" }
func (SelfSubjectRulesReviewCheck) Name() string                { return "k8s-selfsubject-rules" }
func (SelfSubjectRulesReviewCheck) Category() findings.Category { return findings.CatKubernetes }
func (SelfSubjectRulesReviewCheck) Access() evidence.AccessProfile {
	return evidence.AccessProfile{LocalReads: true, AuthorizationReviews: true}
}

func (c SelfSubjectRulesReviewCheck) Evaluate(ctx Context) []findings.Finding {
	if ctx.Kube == nil || !ctx.Kube.Available() {
		return nil
	}
	ns := ctx.Kube.Namespace()
	review, ok := ctx.Kube.RulesReview(ns)
	if !ok || review == nil {
		return nil
	}

	var (
		wildcardAll      bool
		wildcardRes      []string
		sensitiveWrites  []string
		canCreatePods    bool
		canReadSecrets   bool
		nodesProxyAccess []string
		nodesProxyVerbs  = map[string]bool{}
		ephemeralWrites  []string
	)
	readWrite := union(readVerbs, writeVerbs)

	for _, rule := range review.ResourceRules {
		verbs := toSet(rule.Verbs)
		groups := toSet(rule.APIGroups)
		if len(groups) == 0 {
			groups = map[string]bool{"": true}
		}
		resources := toSet(rule.Resources)

		if verbs["*"] && resources["*"] && groups["*"] {
			wildcardAll = true
		}
		if verbs["*"] {
			for r := range resources {
				if r != "*" {
					wildcardRes = append(wildcardRes, r)
				}
			}
		}
		if resources["*"] {
			if hit := intersect(verbs, readWrite); len(hit) > 0 {
				nodesProxyAccess = append(nodesProxyAccess, "nodes/proxy")
				for v := range hit {
					nodesProxyVerbs[v] = true
				}
			}
			if anyKey(verbs, readVerbs) {
				canReadSecrets = true
			}
			if verbs["create"] || verbs["*"] {
				canCreatePods = true
			}
			if verbs["patch"] || verbs["update"] || verbs["*"] {
				ephemeralWrites = append(ephemeralWrites, "pods/ephemeralcontainers")
			}
		}
		for r := range resources {
			if readDangerousResources[r] {
				if hit := intersect(verbs, readWrite); len(hit) > 0 {
					nodesProxyAccess = append(nodesProxyAccess, r)
					for v := range hit {
						nodesProxyVerbs[v] = true
					}
				}
			}
			if highlySensitiveResources[r] {
				if anyKey(verbs, writeVerbs) {
					sensitiveWrites = append(sensitiveWrites, r)
				}
				if r == "secrets" && anyKey(verbs, readVerbs) {
					canReadSecrets = true
				}
				if r == "pods" && (verbs["create"] || verbs["*"]) {
					canCreatePods = true
				}
				if r == "pods/ephemeralcontainers" && (verbs["patch"] || verbs["update"] || verbs["*"]) {
					ephemeralWrites = append(ephemeralWrites, r)
				}
			}
		}
	}

	// Confirm high-impact candidates as concrete request tuples before scoring;
	// SelfSubjectRulesReview is broad and can be incomplete.
	if len(nodesProxyAccess) > 0 && !allowed(ctx.Kube, kube.ResourceAttributes{Verb: "get", Resource: "nodes", Subresource: "proxy"}) {
		nodesProxyAccess = nil
	}
	if canReadSecrets && !allowed(ctx.Kube, kube.ResourceAttributes{Verb: "list", Resource: "secrets", Namespace: ns}) {
		canReadSecrets = false
	}
	if canCreatePods && !allowed(ctx.Kube, kube.ResourceAttributes{Verb: "create", Resource: "pods", Namespace: ns}) {
		canCreatePods = false
	}
	if len(ephemeralWrites) > 0 &&
		!allowed(ctx.Kube, kube.ResourceAttributes{Verb: "patch", Resource: "pods", Subresource: "ephemeralcontainers", Namespace: ns}) &&
		!allowed(ctx.Kube, kube.ResourceAttributes{Verb: "update", Resource: "pods", Subresource: "ephemeralcontainers", Namespace: ns}) {
		ephemeralWrites = nil
	}

	clusterTakeover := false
	if wildcardAll {
		clusterTakeover = allowed(ctx.Kube, kube.ResourceAttributes{Verb: "create", Group: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}) &&
			allowed(ctx.Kube, kube.ResourceAttributes{Verb: "bind", Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Name: "cluster-admin"}) &&
			allowed(ctx.Kube, kube.ResourceAttributes{Verb: "create", Resource: "pods", Namespace: "kube-system"}) &&
			allowed(ctx.Kube, kube.ResourceAttributes{Verb: "list", Resource: "secrets", Namespace: "kube-system"})
	}

	var out []findings.Finding

	if len(nodesProxyAccess) > 0 {
		res := sortedUnique(nodesProxyAccess)
		out = append(out, findings.Finding{
			ID:           "EW-K8S-006",
			Title:        "Service account has GET on " + strings.Join(res, ", ") + " — this is RCE, not read-only",
			Severity:     findings.SevCritical,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatKubernetes,
			Evidence:     "Verbs " + fmtSet(nodesProxyVerbs) + " on " + strings.Join(res, ", ") + " in namespace '" + ns + "'",
			WhyItMatters: "nodes/proxy proxies to the Kubelet, whose WebSocket exec endpoints run over HTTP GET — so GET here means arbitrary command execution in any pod on the node, bypassing audit and admission.",
			Remediation:  "Remove get/list/watch on nodes/proxy and nodes/log; use the audited pods/exec API instead.",
			References:   []string{"https://horizon3.ai/attack-research/when-read-only-isnt-k8s-nodes-proxy-get-to-rce/"},
		})
	}

	if len(ephemeralWrites) > 0 {
		out = append(out, findings.Finding{
			ID:           "EW-K8S-008",
			Title:        "Service account can write pods/ephemeralcontainers",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatKubernetes,
			Evidence:     "create/update on 'pods/ephemeralcontainers' allowed in namespace '" + ns + "'",
			WhyItMatters: "Writing pods/ephemeralcontainers injects a debug container into any running pod, sharing its PID/network/IPC — effectively RCE in the target pod without creating a new pod that might alert.",
			Remediation:  "Remove create/update on pods/ephemeralcontainers unless the account is a human-supervised debug identity.",
			References:   []string{"https://kubernetes.io/docs/concepts/workloads/pods/ephemeral-containers/"},
		})
	}

	if clusterTakeover {
		out = append(out, findings.Finding{
			ID:           "EW-K8S-005",
			Title:        "Service account has cluster-admin equivalent rights (verbs=*, resources=*)",
			Severity:     findings.SevCritical,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatKubernetes,
			Evidence:     "SelfSubjectRulesReview in namespace '" + ns + "' returned a rule with verbs=['*'] resources=['*'] apiGroups=['*'], confirmed by access review",
			WhyItMatters: "A workload whose account holds wildcard permissions is indistinguishable from cluster-admin: any RCE in it compromises the whole cluster.",
			Remediation:  "Bind a least-privilege Role to this ServiceAccount; never grant cluster-admin to workload accounts.",
			References:   []string{unit42K8s, "https://kubernetes.io/docs/reference/access-authn-authz/rbac/"},
		})
	} else {
		if wildcardAll {
			wildcardRes = append(wildcardRes, "namespace-scoped wildcard")
		}
		if canReadSecrets {
			out = append(out, findings.Finding{
				ID:           "EW-K8S-005-SECRETS-READ",
				Title:        "Service account can read Kubernetes secrets",
				Severity:     findings.SevHigh,
				Confidence:   findings.ConfHigh,
				Category:     findings.CatKubernetes,
				Evidence:     "get/list on 'secrets' allowed in namespace '" + ns + "'",
				WhyItMatters: "Secret read access typically yields database passwords and cloud credentials for lateral movement — the top post-compromise step.",
				Remediation:  "Remove get/list/watch on 'secrets'; use envFrom with named secrets instead of broad API access.",
				References:   []string{unit42K8s},
			})
		}
		if canCreatePods {
			out = append(out, findings.Finding{
				ID:           "EW-K8S-005-PODS-CREATE",
				Title:        "Service account can create pods (privilege escalation primitive)",
				Severity:     findings.SevHigh,
				Confidence:   findings.ConfHigh,
				Category:     findings.CatKubernetes,
				Evidence:     "create on 'pods' allowed in namespace '" + ns + "'",
				WhyItMatters: "Pod-create rights let an attacker schedule a privileged or hostPath pod and pivot onto a node unless a Pod Security Admission policy blocks it.",
				Remediation:  "Remove pod-create rights or enforce a 'restricted' Pod Security Standard on the namespace.",
				References:   []string{unit42K8s, "https://kubernetes.io/docs/concepts/security/pod-security-standards/"},
			})
		}
		if len(sensitiveWrites) > 0 {
			u := sortedUnique(sensitiveWrites)
			out = append(out, findings.Finding{
				ID:           "EW-K8S-005-SENSITIVE-WRITE",
				Title:        "Service account can write sensitive resources: " + strings.Join(u, ", "),
				Severity:     findings.SevMedium,
				Confidence:   findings.ConfLow,
				Category:     findings.CatKubernetes,
				Evidence:     "Write verbs allowed on " + strings.Join(u, ", ") + " in namespace '" + ns + "'",
				WhyItMatters: "Write access to workloads or identity resources is a sensitive primitive; escalation depends on the exact verb, scope, bind/escalate rights, and admission controls.",
				Remediation:  "Restrict the account's Role to read-only verbs on these resources unless write is strictly required.",
				References:   []string{unit42K8s},
			})
		}
		if len(wildcardRes) > 0 {
			u := sortedUnique(wildcardRes)
			shown := u
			if len(shown) > 5 {
				shown = shown[:5]
			}
			out = append(out, findings.Finding{
				ID:           "EW-K8S-005-WILDCARD-VERBS",
				Title:        "Service account has wildcard verbs on resources: " + strings.Join(shown, ", "),
				Severity:     findings.SevMedium,
				Confidence:   findings.ConfMedium,
				Category:     findings.CatKubernetes,
				Evidence:     "verbs=['*'] on resources=" + strings.Join(capSlice(u, 10), ", ") + " in namespace '" + ns + "'",
				WhyItMatters: "Wildcard verbs include delete and deletecollection; even on innocuous resources this enables denial-of-service or persistence.",
				Remediation:  "Replace verbs=['*'] with an explicit verb list.",
			})
		}
	}

	if len(out) == 0 && len(review.ResourceRules) > 0 {
		details := "Namespace '" + ns + "': " + strconv.Itoa(len(review.ResourceRules)) + " resource rules, " + strconv.Itoa(review.NonResourceRules) + " non-resource rules"
		if review.Incomplete {
			details += "; incomplete=true"
		}
		if review.EvaluationError != "" {
			details += "; evaluationError=" + review.EvaluationError
		}
		out = append(out, findings.Finding{
			ID:           "EW-K8S-005",
			Title:        "SelfSubjectRulesReview succeeded (" + strconv.Itoa(len(review.ResourceRules)) + " resource rules)",
			Severity:     findings.SevInfo,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatKubernetes,
			Evidence:     details,
			WhyItMatters: "No clearly dangerous RBAC rules were detected for this account in this namespace; review the full set with `kubectl auth can-i --list`.",
			Remediation:  "None — informational.",
			References:   []string{unit42K8s},
		})
	}
	return out
}

// allowed runs one SelfSubjectAccessReview and returns whether it was allowed.
func allowed(c kube.Client, attr kube.ResourceAttributes) bool {
	ok, done := c.AccessReview(attr)
	return done && ok
}

// --- small set helpers ---

func toSet(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func union(a, b map[string]bool) map[string]bool {
	m := make(map[string]bool, len(a)+len(b))
	for k := range a {
		m[k] = true
	}
	for k := range b {
		m[k] = true
	}
	return m
}

func intersect(a, b map[string]bool) map[string]bool {
	m := map[string]bool{}
	for k := range a {
		if b[k] {
			m[k] = true
		}
	}
	return m
}

// anyKey reports whether any key of a is in b.
func anyKey(a, b map[string]bool) bool {
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}

func sortedUnique(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func fmtSet(m map[string]bool) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return "[" + strings.Join(keys, " ") + "]"
}

func capSlice(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

// AdmissionWebhookFailurePolicyCheck audits admission webhook failurePolicy and
// namespace/object selectors (EW-K8S-007). It performs a read-only GET/LIST of
// the Validating/Mutating webhook configurations — it never mutates them.
// Active mode.
type AdmissionWebhookFailurePolicyCheck struct{}

func (AdmissionWebhookFailurePolicyCheck) ID() string                  { return "EW-K8S-007" }
func (AdmissionWebhookFailurePolicyCheck) Name() string                { return "k8s-admission-webhook-failurepolicy" }
func (AdmissionWebhookFailurePolicyCheck) Category() findings.Category { return findings.CatKubernetes }
func (AdmissionWebhookFailurePolicyCheck) Access() evidence.AccessProfile {
	return evidence.AccessProfile{LocalReads: true, KubernetesReads: true}
}

func (c AdmissionWebhookFailurePolicyCheck) Evaluate(ctx Context) []findings.Finding {
	if ctx.Kube == nil || !ctx.Kube.Available() {
		return nil
	}
	var out []findings.Finding
	for _, kind := range []kube.WebhookKind{kube.ValidatingWebhook, kube.MutatingWebhook} {
		configs, ok := ctx.Kube.ListWebhooks(kind)
		if !ok {
			continue
		}
		validating := kind == kube.ValidatingWebhook
		for _, cfg := range configs {
			for _, hook := range cfg.Webhooks {
				securityRelevant := matchesPodWrites(hook) && looksSecurityRelevant(cfg.Name, hook.Name)
				label := string(kind) + " '" + cfg.Name + "' webhook '" + hook.Name + "'"

				if hook.FailurePolicy == "Ignore" {
					sev := findings.SevInfo
					conf := findings.ConfLow
					if securityRelevant {
						conf = findings.ConfMedium
						if validating {
							sev = findings.SevHigh
						}
					}
					out = append(out, findings.Finding{
						ID:           "EW-K8S-007-FAILUREPOLICY-IGNORE",
						Title:        label + " has failurePolicy=Ignore",
						Severity:     sev,
						Confidence:   conf,
						Category:     findings.CatKubernetes,
						Evidence:     label + " has failurePolicy=Ignore; a webhook call error lets matching requests continue through the remaining admission chain.",
						WhyItMatters: "Fail-open is exploitable for a validating webhook whose rules protect the target operation when an attacker can also force a call failure. Other admission plugins (e.g. built-in Pod Security Admission) still evaluate the request.",
						Remediation:  "Set failurePolicy: Fail for security-enforcing validating webhooks; fail-open can remain appropriate for non-security mutating webhooks. Replicate critical backends.",
						References: []string{
							"https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/",
							"https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/",
						},
					})
				}

				if securityRelevant && excludesKubeSystem(hook.NamespaceSelector) {
					out = append(out, findings.Finding{
						ID:           "EW-K8S-007-NS-EXCLUDE-KUBE-SYSTEM",
						Title:        label + " excludes namespace 'kube-system'",
						Severity:     findings.SevMedium,
						Confidence:   findings.ConfMedium,
						Category:     findings.CatKubernetes,
						Evidence:     label + " excludes namespace 'kube-system' via namespaceSelector; privileged pods deployed there bypass this admission policy.",
						WhyItMatters: "kube-system pods run with host-level privileges. Excluding it from a security-enforcing webhook lets any principal with pod-create rights there deploy a privileged pod that bypasses policy checks.",
						Remediation:  "Remove the kube-system exclusion from the namespaceSelector for security-enforcing webhooks; scope pod-create rights in kube-system tightly.",
						References:   []string{"https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/"},
					})
				}

				if securityRelevant && !selectorEmpty(hook.ObjectSelector) && excludesNodesOrSystem(hook.ObjectSelector) {
					out = append(out, findings.Finding{
						ID:           "EW-K8S-007-OBJECTSELECTOR-EXCLUDE",
						Title:        label + " objectSelector may exclude system objects",
						Severity:     findings.SevMedium,
						Confidence:   findings.ConfMedium,
						Category:     findings.CatKubernetes,
						Evidence:     label + " objectSelector " + formatSelector(hook.ObjectSelector),
						WhyItMatters: "An objectSelector that excludes system or node objects may let privileged workloads bypass admission policy checks.",
						Remediation:  "Audit the objectSelector so no critical system objects are excluded from policy enforcement.",
						References:   []string{"https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/"},
					})
				}
			}
		}
	}
	return out
}

// matchesPodWrites reports whether any rule covers CREATE/UPDATE on pods in the
// core API group — the operations a pod-admission policy would guard.
func matchesPodWrites(hook kube.Webhook) bool {
	for _, r := range hook.Rules {
		ops := toSet(r.Operations)
		resources := toSet(r.Resources)
		groups := toSet(r.APIGroups)
		if (ops["CREATE"] || ops["UPDATE"] || ops["*"]) &&
			(resources["pods"] || resources["pods/*"] || resources["*"]) &&
			(groups[""] || groups["*"]) {
			return true
		}
	}
	return false
}

// looksSecurityRelevant is a heuristic over the configuration and hook names.
func looksSecurityRelevant(configName, hookName string) bool {
	text := strings.ToLower(configName + " " + hookName)
	for _, tok := range []string{
		"gatekeeper", "kyverno", "policy", "security", "secure",
		"pod-security", "admission", "validate", "guardrail",
	} {
		if strings.Contains(text, tok) {
			return true
		}
	}
	return false
}

// excludesKubeSystem reports a namespaceSelector that explicitly NotIn-excludes
// kube-system by the standard metadata.name label.
func excludesKubeSystem(sel kube.LabelSelector) bool {
	for _, e := range sel.MatchExpressions {
		if e.Key == "kubernetes.io/metadata.name" && e.Operator == "NotIn" {
			for _, v := range e.Values {
				if v == "kube-system" {
					return true
				}
			}
		}
	}
	return false
}

// excludesNodesOrSystem reports an objectSelector NotIn-excluding node/system values.
func excludesNodesOrSystem(sel kube.LabelSelector) bool {
	for _, e := range sel.MatchExpressions {
		if e.Operator != "NotIn" {
			continue
		}
		for _, v := range e.Values {
			lv := strings.ToLower(v)
			if strings.Contains(lv, "node") || strings.Contains(lv, "system") {
				return true
			}
		}
	}
	return false
}

func selectorEmpty(sel kube.LabelSelector) bool {
	return len(sel.MatchLabels) == 0 && len(sel.MatchExpressions) == 0
}

// formatSelector renders a label selector deterministically for evidence.
func formatSelector(sel kube.LabelSelector) string {
	var parts []string
	for _, e := range sel.MatchExpressions {
		parts = append(parts, e.Key+" "+e.Operator+" ["+strings.Join(e.Values, ",")+"]")
	}
	if len(sel.MatchLabels) > 0 {
		keys := make([]string, 0, len(sel.MatchLabels))
		for k := range sel.MatchLabels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts = append(parts, k+"="+sel.MatchLabels[k])
		}
	}
	return "matchExpressions: " + strings.Join(parts, "; ")
}
