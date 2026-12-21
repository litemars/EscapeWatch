// Package kube is the authenticated, read-only Kubernetes API surface for the
// active mode. It performs only GET/LIST reads and the non-persistent
// SelfSubjectRulesReview / SelfSubjectAccessReview POSTs that the safety
// contract permits — these ask the API server what the current identity may do;
// they never create, mutate, or delete cluster objects. The Client is an
// interface so checks can be tested against a fake without a live cluster.
package kube

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/litemars/escapewatch/internal/evidence"
)

const (
	tokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	caPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	nsPath    = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

	requestTimeout = 5 * time.Second
	maxBody        = 1 << 20 // 1 MiB cap on any API response.
)

// ResourceRule is one effective RBAC rule from SelfSubjectRulesReview.
type ResourceRule struct {
	Verbs     []string
	APIGroups []string
	Resources []string
}

// RulesReview is the parsed SelfSubjectRulesReview status.
type RulesReview struct {
	ResourceRules    []ResourceRule
	NonResourceRules int
	Incomplete       bool
	EvaluationError  string
}

// ResourceAttributes names one exact operation for a SelfSubjectAccessReview.
type ResourceAttributes struct {
	Verb, Group, Version, Resource, Subresource, Namespace, Name string
}

// WebhookKind selects which admission configuration list to read.
type WebhookKind string

const (
	ValidatingWebhook WebhookKind = "ValidatingWebhookConfiguration"
	MutatingWebhook   WebhookKind = "MutatingWebhookConfiguration"
)

// SelectorRequirement is one matchExpressions entry of a label selector.
type SelectorRequirement struct {
	Key      string
	Operator string
	Values   []string
}

// LabelSelector is a namespaceSelector or objectSelector.
type LabelSelector struct {
	MatchLabels      map[string]string
	MatchExpressions []SelectorRequirement
}

// WebhookRule is one rules[] entry of an admission webhook.
type WebhookRule struct {
	Operations []string
	Resources  []string
	APIGroups  []string
}

// Webhook is one webhook within an admission configuration. FailurePolicy
// defaults to "Fail" when the server omits it.
type Webhook struct {
	Name              string
	FailurePolicy     string
	Rules             []WebhookRule
	NamespaceSelector LabelSelector
	ObjectSelector    LabelSelector
}

// WebhookConfig is one admission configuration object (metadata.name + webhooks).
type WebhookConfig struct {
	Name     string
	Webhooks []Webhook
}

// Client is the read-only Kubernetes API surface available in the active mode.
type Client interface {
	// Available reports whether an in-cluster client could be built (API host,
	// token, and TLS trust are present).
	Available() bool
	// Host returns the API "host:port" for evidence strings.
	Host() string
	// Namespace returns the pod's namespace.
	Namespace() string
	// RulesReview enumerates the current identity's effective RBAC in a namespace.
	RulesReview(namespace string) (*RulesReview, bool)
	// AccessReview asks whether one exact operation is allowed for the current
	// identity. It is a non-persistent authorization query, not the operation.
	AccessReview(attr ResourceAttributes) (allowed bool, ok bool)
	// ListWebhooks performs a GET/LIST of admission webhook configurations of the
	// given kind. Read-only; it never mutates the configurations.
	ListWebhooks(kind WebhookKind) ([]WebhookConfig, bool)
}

// RealClient talks to the in-cluster API server over HTTPS with the mounted
// ServiceAccount token and CA.
type RealClient struct {
	host      string
	token     string
	namespace string
	http      *http.Client
	available bool
}

// NewRealClient builds a client from the mounted ServiceAccount credentials and
// the API host:port. If any credential is missing it returns a client whose
// Available() is false; callers must check that before use.
func NewRealClient(src evidence.Source, hostPort string) *RealClient {
	c := &RealClient{host: hostPort, namespace: "default"}
	if hostPort == "" {
		return c
	}
	token, ok := src.ReadFile(tokenPath)
	if !ok || strings.TrimSpace(token) == "" {
		return c
	}
	c.token = strings.TrimSpace(token)
	if ns, ok := src.ReadFile(nsPath); ok {
		if ns = strings.TrimSpace(ns); ns != "" {
			c.namespace = ns
		}
	}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca, ok := src.ReadFile(caPath); ok {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM([]byte(ca)) {
			tlsConf.RootCAs = pool
		}
	}
	c.http = &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsConf,
			DialContext:     (&net.Dialer{Timeout: requestTimeout}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	c.available = true
	return c
}

func (c *RealClient) Available() bool   { return c.available }
func (c *RealClient) Host() string      { return c.host }
func (c *RealClient) Namespace() string { return c.namespace }

func (c *RealClient) post(apiPath string, body any, out any) bool {
	if !c.available {
		return false
	}
	buf, err := json.Marshal(body)
	if err != nil {
		return false
	}
	req, err := http.NewRequest(http.MethodPost, "https://"+c.host+apiPath, bytes.NewReader(buf))
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return false
	}
	return json.Unmarshal(data, out) == nil
}

// get performs a read-only GET and decodes the JSON body into out.
func (c *RealClient) get(apiPath string, out any) bool {
	if !c.available {
		return false
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+c.host+apiPath, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return false
	}
	return json.Unmarshal(data, out) == nil
}

func (c *RealClient) ListWebhooks(kind WebhookKind) ([]WebhookConfig, bool) {
	var apiPath string
	switch kind {
	case ValidatingWebhook:
		apiPath = "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations"
	case MutatingWebhook:
		apiPath = "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations"
	default:
		return nil, false
	}
	var resp struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Webhooks []struct {
				Name          string `json:"name"`
				FailurePolicy string `json:"failurePolicy"`
				Rules         []struct {
					Operations []string `json:"operations"`
					Resources  []string `json:"resources"`
					APIGroups  []string `json:"apiGroups"`
				} `json:"rules"`
				NamespaceSelector jsonLabelSelector `json:"namespaceSelector"`
				ObjectSelector    jsonLabelSelector `json:"objectSelector"`
			} `json:"webhooks"`
		} `json:"items"`
	}
	if !c.get(apiPath, &resp) {
		return nil, false
	}
	var out []WebhookConfig
	for _, item := range resp.Items {
		cfg := WebhookConfig{Name: orUnknown(item.Metadata.Name)}
		for _, h := range item.Webhooks {
			w := Webhook{
				Name:              orUnknown(h.Name),
				FailurePolicy:     h.FailurePolicy,
				NamespaceSelector: h.NamespaceSelector.to(),
				ObjectSelector:    h.ObjectSelector.to(),
			}
			if w.FailurePolicy == "" {
				w.FailurePolicy = "Fail" // API default when omitted.
			}
			for _, r := range h.Rules {
				w.Rules = append(w.Rules, WebhookRule{Operations: r.Operations, Resources: r.Resources, APIGroups: r.APIGroups})
			}
			cfg.Webhooks = append(cfg.Webhooks, w)
		}
		out = append(out, cfg)
	}
	return out, true
}

// jsonLabelSelector decodes a Kubernetes label selector.
type jsonLabelSelector struct {
	MatchLabels      map[string]string `json:"matchLabels"`
	MatchExpressions []struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values"`
	} `json:"matchExpressions"`
}

func (s jsonLabelSelector) to() LabelSelector {
	ls := LabelSelector{MatchLabels: s.MatchLabels}
	for _, e := range s.MatchExpressions {
		ls.MatchExpressions = append(ls.MatchExpressions, SelectorRequirement{Key: e.Key, Operator: e.Operator, Values: e.Values})
	}
	return ls
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func (c *RealClient) RulesReview(namespace string) (*RulesReview, bool) {
	body := map[string]any{
		"kind":       "SelfSubjectRulesReview",
		"apiVersion": "authorization.k8s.io/v1",
		"spec":       map[string]any{"namespace": namespace},
	}
	var resp struct {
		Status struct {
			ResourceRules []struct {
				Verbs     []string `json:"verbs"`
				APIGroups []string `json:"apiGroups"`
				Resources []string `json:"resources"`
			} `json:"resourceRules"`
			NonResourceRules []json.RawMessage `json:"nonResourceRules"`
			Incomplete       bool              `json:"incomplete"`
			EvaluationError  string            `json:"evaluationError"`
		} `json:"status"`
	}
	if !c.post("/apis/authorization.k8s.io/v1/selfsubjectrulesreview", body, &resp) {
		return nil, false
	}
	rr := &RulesReview{
		NonResourceRules: len(resp.Status.NonResourceRules),
		Incomplete:       resp.Status.Incomplete,
		EvaluationError:  resp.Status.EvaluationError,
	}
	for _, r := range resp.Status.ResourceRules {
		rr.ResourceRules = append(rr.ResourceRules, ResourceRule{Verbs: r.Verbs, APIGroups: r.APIGroups, Resources: r.Resources})
	}
	return rr, true
}

func (c *RealClient) AccessReview(attr ResourceAttributes) (bool, bool) {
	ra := map[string]any{"verb": attr.Verb, "group": attr.Group, "version": "v1", "resource": attr.Resource}
	if attr.Namespace != "" {
		ra["namespace"] = attr.Namespace
	}
	if attr.Subresource != "" {
		ra["subresource"] = attr.Subresource
	}
	if attr.Name != "" {
		ra["name"] = attr.Name
	}
	body := map[string]any{
		"kind":       "SelfSubjectAccessReview",
		"apiVersion": "authorization.k8s.io/v1",
		"spec":       map[string]any{"resourceAttributes": ra},
	}
	var resp struct {
		Status struct {
			Allowed bool `json:"allowed"`
		} `json:"status"`
	}
	if !c.post("/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", body, &resp) {
		return false, false
	}
	return resp.Status.Allowed, true
}
