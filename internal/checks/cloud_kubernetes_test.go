package checks

import (
	"testing"

	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

const imdsIndexURL = "http://169.254.169.254/latest/meta-data/"

func TestCloudMetadataNilProberNoNetwork(t *testing.T) {
	// Local-only run: Prober is nil, so the check must do nothing.
	if got := (CloudMetadataCheck{}).Evaluate(Context{Src: evidence.MapSource{}}); len(got) != 0 {
		t.Fatalf("nil prober must mean no network findings, got %+v", got)
	}
}

func TestCloudMetadataIMDSv1(t *testing.T) {
	prober := evidence.MapProber{
		Reachable: map[string]bool{"169.254.169.254:80": true},
		GetStatus: map[string]evidence.ProbeResponse{imdsIndexURL: {Status: 200}},
	}
	got := CloudMetadataCheck{}.Evaluate(Context{Src: evidence.MapSource{}, Prober: prober})
	reach := findByID(got, "EW-CLOUD-001")
	if reach == nil || reach.Severity != findings.SevMedium {
		t.Fatalf("expected EW-CLOUD-001 medium, got %+v", got)
	}
	imds := findByID(got, "EW-CLOUD-002")
	if imds == nil || imds.Severity != findings.SevHigh {
		t.Fatalf("expected EW-CLOUD-002 high (IMDSv1), got %+v", got)
	}
}

func TestCloudMetadataIMDSv2Enforced(t *testing.T) {
	prober := evidence.MapProber{
		Reachable: map[string]bool{"169.254.169.254:80": true},
		GetStatus: map[string]evidence.ProbeResponse{imdsIndexURL: {Status: 401}},
	}
	got := CloudMetadataCheck{}.Evaluate(Context{Src: evidence.MapSource{}, Prober: prober})
	imds := findByID(got, "EW-CLOUD-002")
	if imds == nil || imds.EffectiveState() != findings.StateControlPresent {
		t.Fatalf("expected EW-CLOUD-002 control-present (IMDSv2), got %+v", got)
	}
}

func TestCloudMetadataUnreachable(t *testing.T) {
	prober := evidence.MapProber{Reachable: map[string]bool{}}
	if got := (CloudMetadataCheck{}).Evaluate(Context{Src: evidence.MapSource{}, Prober: prober}); len(got) != 0 {
		t.Fatalf("unreachable metadata should produce no findings, got %+v", got)
	}
}

func TestCloudMetadataNeedsActive(t *testing.T) {
	if !(CloudMetadataCheck{}).Access().NeedsActive() {
		t.Fatal("CloudMetadataCheck must declare active access so the evaluator gates it")
	}
}

func TestKubeconfigWithCredentials(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{
		"/root/.kube/config": "apiVersion: v1\nusers:\n- user:\n    client-certificate-data: Zm9v\n",
	}}
	f := findByID(KubeconfigCheck{}.Evaluate(Context{Src: src}), "EW-K8S-004")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("expected EW-K8S-004 high, got %+v", f)
	}
}

func TestKubeconfigWithoutCredentialsIgnored(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{
		"/root/.kube/config": "apiVersion: v1\nclusters: []\n",
	}}
	if got := (KubeconfigCheck{}).Evaluate(Context{Src: src}); len(got) != 0 {
		t.Fatalf("a kubeconfig without credential markers must not be flagged, got %+v", got)
	}
}

func TestKubeconfigFromEnvVar(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{
		"/proc/self/environ": "KUBECONFIG=/mnt/kc.yaml\x00PATH=/bin\x00",
		"/mnt/kc.yaml":       "users:\n- user:\n    token: abc\n",
	}}
	if findByID(KubeconfigCheck{}.Evaluate(Context{Src: src}), "EW-K8S-004") == nil {
		t.Fatal("expected EW-K8S-004 for KUBECONFIG-pointed file with a token")
	}
}
