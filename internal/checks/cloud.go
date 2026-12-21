package checks

import (
	"strconv"

	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

// metadataEndpoint is a cloud metadata service IP and its description.
type metadataEndpoint struct {
	ip   string
	desc string
}

// metadataEndpoints are the link-local metadata service addresses, in a fixed
// order for deterministic output.
var metadataEndpoints = []metadataEndpoint{
	{"169.254.169.254", "AWS/GCP/Azure metadata service"},
	{"100.100.100.200", "Alibaba Cloud metadata service"},
	{"169.254.170.2", "AWS ECS task metadata"},
}

const imdsConfigRef = "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html"

// CloudMetadataCheck reports cloud metadata endpoint reachability (EW-CLOUD-001)
// and AWS IMDSv1/v2 posture (EW-CLOUD-002). It observes reachability and the
// unauthenticated index response only; it never requests a credential path, per
// the safety contract. Requires the active mode (declares network endpoints).
type CloudMetadataCheck struct{}

func (CloudMetadataCheck) ID() string                  { return "EW-CLOUD-001" }
func (CloudMetadataCheck) Name() string                { return "cloud-metadata" }
func (CloudMetadataCheck) Category() findings.Category { return findings.CatCloud }

func (CloudMetadataCheck) Access() evidence.AccessProfile {
	ips := make([]string, 0, len(metadataEndpoints))
	for _, e := range metadataEndpoints {
		ips = append(ips, e.ip)
	}
	return evidence.AccessProfile{LocalReads: true, NetworkEndpoints: ips}
}

func (c CloudMetadataCheck) Evaluate(ctx Context) []findings.Finding {
	if ctx.Prober == nil {
		return nil // active mode is off; no network probing
	}
	var out []findings.Finding
	for _, e := range metadataEndpoints {
		if !ctx.Prober.TCPReachable(e.ip, 80) {
			continue
		}

		note := ""
		if e.ip == "169.254.169.254" {
			if f, suffix, ok := c.imdsPosture(ctx); ok {
				out = append(out, f)
				note = suffix
			}
		}

		out = append(out, findings.Finding{
			ID:           "EW-CLOUD-001",
			Title:        "Cloud metadata endpoint reachable: " + e.ip,
			Severity:     findings.SevMedium,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatCloud,
			Evidence:     e.desc + " at " + e.ip + ":80 is reachable" + note,
			WhyItMatters: "A reachable metadata endpoint can expose instance credentials, IAM roles, and configuration via SSRF or a compromised workload.",
			Remediation:  "Block metadata access from workloads with a NetworkPolicy, and require IMDSv2 session tokens on AWS.",
			References:   []string{imdsConfigRef},
		})
	}
	return out
}

// imdsPosture classifies AWS IMDS as v1 (tokenless 200) or v2 (401/403) by an
// unauthenticated GET of the metadata index only — never a credential path.
// Returns the EW-CLOUD-002 finding, a one-line suffix for EW-CLOUD-001, and ok.
func (c CloudMetadataCheck) imdsPosture(ctx Context) (findings.Finding, string, bool) {
	status, _, ok := ctx.Prober.HTTPGetStatus("http://169.254.169.254/latest/meta-data/")
	if !ok {
		return findings.Finding{}, "", false
	}
	switch {
	case status == 200:
		return findings.Finding{
			ID:           "EW-CLOUD-002",
			Title:        "AWS IMDSv1 tokenless metadata access is active",
			Severity:     findings.SevHigh,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatCloud,
			Evidence:     "Unauthenticated GET /latest/meta-data/ returned HTTP 200 — IMDSv1 permits tokenless metadata requests (no credential path was requested).",
			WhyItMatters: "IMDSv1 lets any tokenless request read instance metadata; combined with an attached instance profile and SSRF, that path leads to credential theft.",
			Remediation:  "Require IMDSv2 (HttpTokens=required) on the instance metadata options; set a low IMDS hop limit for pods.",
			References:   []string{imdsConfigRef},
		}, " (IMDSv1 active — tokenless metadata permitted)", true
	case status == 401 || status == 403:
		return findings.Finding{
			ID:           "EW-CLOUD-002",
			Title:        "AWS IMDSv2 enforced",
			Severity:     findings.SevInfo,
			Confidence:   findings.ConfHigh,
			Category:     findings.CatCloud,
			Evidence:     "Unauthenticated GET /latest/meta-data/ returned HTTP " + strconv.Itoa(status) + " — IMDSv2 requires a session token.",
			WhyItMatters: "IMDSv2 enforcement requires session tokens for metadata access, mitigating SSRF-based credential theft.",
			Remediation:  "No action required — IMDSv2 is enforced.",
			References:   []string{imdsConfigRef},
		}, " (IMDSv2 enforced)", true
	}
	return findings.Finding{}, "", false
}
