package kube

// FakeClient is an in-memory Client for tests. Rules is returned by
// RulesReview; Allowed maps an access-review key to its verdict (missing keys
// are denied). AvailableV and HostV/NamespaceV set the trivial accessors.
type FakeClient struct {
	AvailableV bool
	HostV      string
	NamespaceV string
	Rules      *RulesReview
	RulesOK    bool
	Allowed    map[string]bool
	// Webhooks maps a WebhookKind to the configurations ListWebhooks returns;
	// WebhooksOK is the second return value (false models a failed list).
	Webhooks   map[WebhookKind][]WebhookConfig
	WebhooksOK bool
}

func (f *FakeClient) Available() bool   { return f.AvailableV }
func (f *FakeClient) Host() string      { return f.HostV }
func (f *FakeClient) Namespace() string { return f.NamespaceV }

func (f *FakeClient) RulesReview(namespace string) (*RulesReview, bool) {
	return f.Rules, f.RulesOK
}

// AccessKey is the canonical key for an access-review lookup in Allowed.
func AccessKey(attr ResourceAttributes) string {
	return attr.Verb + "|" + attr.Group + "|" + attr.Resource + "|" + attr.Subresource + "|" + attr.Namespace + "|" + attr.Name
}

func (f *FakeClient) AccessReview(attr ResourceAttributes) (bool, bool) {
	if f.Allowed == nil {
		return false, true
	}
	return f.Allowed[AccessKey(attr)], true
}

func (f *FakeClient) ListWebhooks(kind WebhookKind) ([]WebhookConfig, bool) {
	if !f.WebhooksOK {
		return nil, false
	}
	return f.Webhooks[kind], true
}
