package checks

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/litemars/escapewatch/internal/discovery"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

func ctxWith(files map[string]string, env discovery.Environment) Context {
	return Context{Env: env, Src: evidence.MapSource{Files: files}}
}

func TestSeccompDisabled(t *testing.T) {
	fs := map[string]string{"/proc/self/status": "Name:\tsh\nSeccomp:\t0\n"}
	got := SeccompCheck{}.Evaluate(ctxWith(fs, discovery.Environment{}))
	if len(got) != 1 || got[0].ID != "EW-PRIV-004" || got[0].Severity != findings.SevHigh {
		t.Fatalf("expected EW-PRIV-004 high, got %+v", got)
	}
	if got[0].EffectiveState() != findings.StateControlWeakness {
		t.Fatalf("expected control-weakness, got %s", got[0].EffectiveState())
	}
}

func TestSeccompStrictIsControlPresent(t *testing.T) {
	fs := map[string]string{"/proc/self/status": "Seccomp:\t1\n"}
	got := SeccompCheck{}.Evaluate(ctxWith(fs, discovery.Environment{}))
	if len(got) != 1 || got[0].ID != "EW-PRIV-005" || got[0].EffectiveState() != findings.StateControlPresent {
		t.Fatalf("expected EW-PRIV-005 control-present, got %+v", got)
	}
}

func TestSeccompFilterDefaultNoFinding(t *testing.T) {
	fs := map[string]string{"/proc/self/status": "Seccomp:\t2\n"}
	if got := (SeccompCheck{}).Evaluate(ctxWith(fs, discovery.Environment{})); len(got) != 0 {
		t.Fatalf("mode 2 (filter) should produce no finding, got %+v", got)
	}
}

func TestSeccompMissingFieldNoFinding(t *testing.T) {
	fs := map[string]string{"/proc/self/status": "Name:\tsh\n"}
	if got := (SeccompCheck{}).Evaluate(ctxWith(fs, discovery.Environment{})); len(got) != 0 {
		t.Fatalf("expected no finding when Seccomp field absent, got %+v", got)
	}
}

func TestRuntimeSocketDetected(t *testing.T) {
	src := evidence.MapSource{Dirs: map[string]bool{"/var/run/docker.sock": true}}
	got := RuntimeSocketCheck{}.Evaluate(Context{Src: src})
	if len(got) != 1 || got[0].ID != "EW-FS-001" || !strings.Contains(got[0].Evidence, "/var/run/docker.sock") {
		t.Fatalf("expected EW-FS-001 for docker.sock, got %+v", got)
	}
	if got[0].Severity != findings.SevCritical {
		t.Fatalf("expected critical, got %s", got[0].Severity)
	}
}

func TestRuntimeSocketAbsent(t *testing.T) {
	if got := (RuntimeSocketCheck{}).Evaluate(Context{Src: evidence.MapSource{}}); len(got) != 0 {
		t.Fatalf("expected no socket findings, got %+v", got)
	}
}

func jwt(payloadJSON string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(payloadJSON)) + ".sig"
}

func TestServiceAccountTokenRedacted(t *testing.T) {
	token := jwt(`{"sub":"system:serviceaccount:prod:api","iss":"kubernetes/serviceaccount"}`)
	fs := map[string]string{
		saTokenPath:     token,
		saNamespacePath: "prod",
	}
	got := ServiceAccountTokenCheck{}.Evaluate(ctxWith(fs, discovery.Environment{IsKubernetes: true}))
	if len(got) != 1 || got[0].ID != "EW-K8S-001" {
		t.Fatalf("expected EW-K8S-001, got %+v", got)
	}
	ev := got[0].Evidence
	if strings.Contains(ev, token) {
		t.Fatal("evidence must not contain the raw token value")
	}
	if !strings.Contains(ev, "system:serviceaccount:prod:api") || !strings.Contains(ev, "namespace=prod") {
		t.Fatalf("evidence should summarize identity, got %q", ev)
	}
}

func TestServiceAccountTokenNotApplicableOffCluster(t *testing.T) {
	fs := map[string]string{saTokenPath: jwt(`{"sub":"x"}`)}
	if got := (ServiceAccountTokenCheck{}).Evaluate(ctxWith(fs, discovery.Environment{IsKubernetes: false})); len(got) != 0 {
		t.Fatalf("expected no finding outside Kubernetes, got %+v", got)
	}
}

// TestActiveChecksAreDeclaredAndGated is a safety assertion: a check may touch
// the network only if it declares the active mode in its AccessProfile (so the
// evaluator gates it off by default), and today the only such checks are in the
// cloud-metadata category. This guards against a check silently performing
// network I/O outside the declared, gated envelope.
func TestActiveChecksAreDeclaredAndGated(t *testing.T) {
	// Active-mode network/authorization checks are confined to the cloud-metadata
	// and kubernetes categories; everything else must be local-only.
	for _, c := range Default() {
		if c.Access().NeedsActive() &&
			c.Category() != findings.CatCloud &&
			c.Category() != findings.CatKubernetes {
			t.Fatalf("check %s needs active access but is not an expected active category (%s)", c.ID(), c.Category())
		}
	}
}
