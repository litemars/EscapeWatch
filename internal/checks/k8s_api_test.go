package checks

import (
	"testing"

	"github.com/litemars/escapewatch/internal/discovery"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
	"github.com/litemars/escapewatch/internal/kube"
)

// kubeCtx builds a Context with an in-cluster environ, a prober, and a Kube client.
func kubeCtx(host string, prober evidence.Prober, client kube.Client) Context {
	files := map[string]string{}
	if host != "" {
		files["/proc/self/environ"] = "KUBERNETES_SERVICE_HOST=" + host + "\x00KUBERNETES_SERVICE_PORT=443\x00"
	}
	return Context{
		Env:    discovery.Environment{IsContainer: true},
		Src:    evidence.MapSource{Files: files},
		Prober: prober,
		Kube:   client,
	}
}

func TestKubeAPIReachability(t *testing.T) {
	prober := evidence.MapProber{Reachable: map[string]bool{"10.0.0.1:443": true}}
	got := KubeAPIReachabilityCheck{}.Evaluate(kubeCtx("10.0.0.1", prober, nil))
	if len(got) != 1 || got[0].ID != "EW-K8S-003" {
		t.Fatalf("expected EW-K8S-003, got %+v", got)
	}
}

func TestKubeAPIReachabilityUnreachable(t *testing.T) {
	prober := evidence.MapProber{Reachable: map[string]bool{}}
	if got := (KubeAPIReachabilityCheck{}).Evaluate(kubeCtx("10.0.0.1", prober, nil)); len(got) != 0 {
		t.Fatalf("unreachable API should yield no finding, got %+v", got)
	}
}

func TestKubeAPIReachabilityNoHostNoProber(t *testing.T) {
	// No KUBERNETES_SERVICE_HOST in env.
	prober := evidence.MapProber{Reachable: map[string]bool{"10.0.0.1:443": true}}
	if got := (KubeAPIReachabilityCheck{}).Evaluate(kubeCtx("", prober, nil)); len(got) != 0 {
		t.Fatalf("no host env should yield no finding, got %+v", got)
	}
	// Nil prober (not active): must not panic and yield nothing.
	if got := (KubeAPIReachabilityCheck{}).Evaluate(kubeCtx("10.0.0.1", nil, nil)); len(got) != 0 {
		t.Fatalf("nil prober should yield no finding, got %+v", got)
	}
}

func TestSelfSubjectRulesNilOrUnavailable(t *testing.T) {
	if got := (SelfSubjectRulesReviewCheck{}).Evaluate(kubeCtx("10.0.0.1", nil, nil)); len(got) != 0 {
		t.Fatalf("nil kube client should yield no finding, got %+v", got)
	}
	client := &kube.FakeClient{AvailableV: false}
	if got := (SelfSubjectRulesReviewCheck{}).Evaluate(kubeCtx("10.0.0.1", nil, client)); len(got) != 0 {
		t.Fatalf("unavailable kube client should yield no finding, got %+v", got)
	}
}

func TestSelfSubjectRulesSecretsRead(t *testing.T) {
	client := &kube.FakeClient{
		AvailableV: true,
		NamespaceV: "team-a",
		RulesOK:    true,
		Rules: &kube.RulesReview{ResourceRules: []kube.ResourceRule{
			{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
		}},
		Allowed: map[string]bool{
			kube.AccessKey(kube.ResourceAttributes{Verb: "list", Resource: "secrets", Namespace: "team-a"}): true,
		},
	}
	got := SelfSubjectRulesReviewCheck{}.Evaluate(kubeCtx("10.0.0.1", nil, client))
	f := findByID(got, "EW-K8S-005-SECRETS-READ")
	if f == nil {
		t.Fatalf("expected EW-K8S-005-SECRETS-READ, got %+v", got)
	}
	if f.Severity != findings.SevHigh {
		t.Fatalf("expected high severity, got %s", f.Severity)
	}
}

func TestSelfSubjectRulesSecretsReadUnconfirmed(t *testing.T) {
	// SelfSubjectRulesReview claims secrets read, but AccessReview denies it:
	// the finding must be suppressed, leaving only the informational summary.
	client := &kube.FakeClient{
		AvailableV: true,
		NamespaceV: "team-a",
		RulesOK:    true,
		Rules: &kube.RulesReview{ResourceRules: []kube.ResourceRule{
			{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
		}},
		Allowed: map[string]bool{}, // nothing confirmed
	}
	got := SelfSubjectRulesReviewCheck{}.Evaluate(kubeCtx("10.0.0.1", nil, client))
	if findByID(got, "EW-K8S-005-SECRETS-READ") != nil {
		t.Fatalf("unconfirmed secrets read must not be reported, got %+v", got)
	}
	if findByID(got, "EW-K8S-005") == nil {
		t.Fatalf("expected informational EW-K8S-005 summary, got %+v", got)
	}
}

func TestSelfSubjectRulesNodesProxyRCE(t *testing.T) {
	client := &kube.FakeClient{
		AvailableV: true,
		NamespaceV: "default",
		RulesOK:    true,
		Rules: &kube.RulesReview{ResourceRules: []kube.ResourceRule{
			{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"nodes/proxy"}},
		}},
		Allowed: map[string]bool{
			kube.AccessKey(kube.ResourceAttributes{Verb: "get", Resource: "nodes", Subresource: "proxy"}): true,
		},
	}
	got := SelfSubjectRulesReviewCheck{}.Evaluate(kubeCtx("10.0.0.1", nil, client))
	f := findByID(got, "EW-K8S-006")
	if f == nil || f.Severity != findings.SevCritical {
		t.Fatalf("expected EW-K8S-006 critical, got %+v", got)
	}
}

func TestSelfSubjectRulesClusterTakeover(t *testing.T) {
	client := &kube.FakeClient{
		AvailableV: true,
		NamespaceV: "default",
		RulesOK:    true,
		Rules: &kube.RulesReview{ResourceRules: []kube.ResourceRule{
			{Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"*"}},
		}},
		Allowed: map[string]bool{
			kube.AccessKey(kube.ResourceAttributes{Verb: "create", Group: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}):               true,
			kube.AccessKey(kube.ResourceAttributes{Verb: "bind", Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Name: "cluster-admin"}): true,
			kube.AccessKey(kube.ResourceAttributes{Verb: "create", Resource: "pods", Namespace: "kube-system"}):                                        true,
			kube.AccessKey(kube.ResourceAttributes{Verb: "list", Resource: "secrets", Namespace: "kube-system"}):                                       true,
		},
	}
	got := SelfSubjectRulesReviewCheck{}.Evaluate(kubeCtx("10.0.0.1", nil, client))
	f := findByID(got, "EW-K8S-005")
	if f == nil || f.Severity != findings.SevCritical {
		t.Fatalf("expected EW-K8S-005 critical cluster takeover, got %+v", got)
	}
}

func TestSelfSubjectRulesSummaryWhenBenign(t *testing.T) {
	// Only an innocuous read right; no dangerous rule confirmed.
	client := &kube.FakeClient{
		AvailableV: true,
		NamespaceV: "default",
		RulesOK:    true,
		Rules: &kube.RulesReview{ResourceRules: []kube.ResourceRule{
			{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"configmaps"}},
		}},
		Allowed: map[string]bool{},
	}
	got := SelfSubjectRulesReviewCheck{}.Evaluate(kubeCtx("10.0.0.1", nil, client))
	if len(got) != 1 || got[0].ID != "EW-K8S-005" || got[0].Severity != findings.SevInfo {
		t.Fatalf("expected a single informational EW-K8S-005, got %+v", got)
	}
}

// podWriteRule is the CREATE-pods rule that makes a webhook "protect pods".
func podWriteRule() kube.WebhookRule {
	return kube.WebhookRule{Operations: []string{"CREATE"}, Resources: []string{"pods"}, APIGroups: []string{""}}
}

func webhookCtx(kind kube.WebhookKind, configs []kube.WebhookConfig) Context {
	client := &kube.FakeClient{
		AvailableV: true,
		NamespaceV: "default",
		WebhooksOK: true,
		Webhooks:   map[kube.WebhookKind][]kube.WebhookConfig{kind: configs},
	}
	return kubeCtx("10.0.0.1", nil, client)
}

func TestWebhookFailOpenSecurityValidating(t *testing.T) {
	cfgs := []kube.WebhookConfig{{
		Name: "kyverno-policy",
		Webhooks: []kube.Webhook{{
			Name:          "validate.kyverno.svc",
			FailurePolicy: "Ignore",
			Rules:         []kube.WebhookRule{podWriteRule()},
		}},
	}}
	got := AdmissionWebhookFailurePolicyCheck{}.Evaluate(webhookCtx(kube.ValidatingWebhook, cfgs))
	f := findByID(got, "EW-K8S-007-FAILUREPOLICY-IGNORE")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("expected EW-K8S-007-FAILUREPOLICY-IGNORE high for security validating webhook, got %+v", got)
	}
}

func TestWebhookFailOpenMutatingIsInfo(t *testing.T) {
	// Same fail-open, but a mutating webhook: not directly exploitable -> INFO.
	cfgs := []kube.WebhookConfig{{
		Name: "kyverno-policy",
		Webhooks: []kube.Webhook{{
			Name:          "mutate.kyverno.svc",
			FailurePolicy: "Ignore",
			Rules:         []kube.WebhookRule{podWriteRule()},
		}},
	}}
	got := AdmissionWebhookFailurePolicyCheck{}.Evaluate(webhookCtx(kube.MutatingWebhook, cfgs))
	f := findByID(got, "EW-K8S-007-FAILUREPOLICY-IGNORE")
	if f == nil || f.Severity != findings.SevInfo {
		t.Fatalf("expected EW-K8S-007-FAILUREPOLICY-IGNORE info for mutating webhook, got %+v", got)
	}
}

func TestWebhookFailOpenNonPodIgnored(t *testing.T) {
	// Fail-open but not security-relevant and not pod-protecting -> INFO/low, no NS/obj findings.
	cfgs := []kube.WebhookConfig{{
		Name: "ingress-defaulter",
		Webhooks: []kube.Webhook{{
			Name:          "default.ingress.svc",
			FailurePolicy: "Ignore",
			Rules:         []kube.WebhookRule{{Operations: []string{"CREATE"}, Resources: []string{"ingresses"}, APIGroups: []string{"networking.k8s.io"}}},
		}},
	}}
	got := AdmissionWebhookFailurePolicyCheck{}.Evaluate(webhookCtx(kube.ValidatingWebhook, cfgs))
	f := findByID(got, "EW-K8S-007-FAILUREPOLICY-IGNORE")
	if f == nil || f.Severity != findings.SevInfo {
		t.Fatalf("expected non-security fail-open to be INFO, got %+v", got)
	}
}

func TestWebhookFailClosedNoFinding(t *testing.T) {
	cfgs := []kube.WebhookConfig{{
		Name: "kyverno-policy",
		Webhooks: []kube.Webhook{{
			Name:          "validate.kyverno.svc",
			FailurePolicy: "Fail",
			Rules:         []kube.WebhookRule{podWriteRule()},
		}},
	}}
	if got := (AdmissionWebhookFailurePolicyCheck{}).Evaluate(webhookCtx(kube.ValidatingWebhook, cfgs)); len(got) != 0 {
		t.Fatalf("fail-closed security webhook should yield no finding, got %+v", got)
	}
}

func TestWebhookExcludesKubeSystem(t *testing.T) {
	cfgs := []kube.WebhookConfig{{
		Name: "gatekeeper-validation",
		Webhooks: []kube.Webhook{{
			Name:          "validate.gatekeeper.sh",
			FailurePolicy: "Fail",
			Rules:         []kube.WebhookRule{podWriteRule()},
			NamespaceSelector: kube.LabelSelector{MatchExpressions: []kube.SelectorRequirement{{
				Key: "kubernetes.io/metadata.name", Operator: "NotIn", Values: []string{"kube-system"},
			}}},
		}},
	}}
	got := AdmissionWebhookFailurePolicyCheck{}.Evaluate(webhookCtx(kube.ValidatingWebhook, cfgs))
	if findByID(got, "EW-K8S-007-NS-EXCLUDE-KUBE-SYSTEM") == nil {
		t.Fatalf("expected EW-K8S-007-NS-EXCLUDE-KUBE-SYSTEM, got %+v", got)
	}
}

func TestWebhookObjectSelectorExcludesSystem(t *testing.T) {
	cfgs := []kube.WebhookConfig{{
		Name: "security-policy",
		Webhooks: []kube.Webhook{{
			Name:          "validate.security.svc",
			FailurePolicy: "Fail",
			Rules:         []kube.WebhookRule{podWriteRule()},
			ObjectSelector: kube.LabelSelector{MatchExpressions: []kube.SelectorRequirement{{
				Key: "tier", Operator: "NotIn", Values: []string{"system-critical"},
			}}},
		}},
	}}
	got := AdmissionWebhookFailurePolicyCheck{}.Evaluate(webhookCtx(kube.ValidatingWebhook, cfgs))
	if findByID(got, "EW-K8S-007-OBJECTSELECTOR-EXCLUDE") == nil {
		t.Fatalf("expected EW-K8S-007-OBJECTSELECTOR-EXCLUDE, got %+v", got)
	}
}

func TestWebhookNilOrUnavailableClient(t *testing.T) {
	if got := (AdmissionWebhookFailurePolicyCheck{}).Evaluate(kubeCtx("10.0.0.1", nil, nil)); len(got) != 0 {
		t.Fatalf("nil kube client should yield no finding, got %+v", got)
	}
	client := &kube.FakeClient{AvailableV: false}
	if got := (AdmissionWebhookFailurePolicyCheck{}).Evaluate(kubeCtx("10.0.0.1", nil, client)); len(got) != 0 {
		t.Fatalf("unavailable client should yield no finding, got %+v", got)
	}
}
