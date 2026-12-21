package checks

import (
	"testing"

	"github.com/litemars/escapewatch/internal/discovery"
	"github.com/litemars/escapewatch/internal/findings"
)

func TestAmbientCapabilitiesDangerous(t *testing.T) {
	// cap_sys_admin is bit 21 -> 0x200000, and is in the dangerous set.
	fs := map[string]string{"/proc/self/status": "CapAmb:\t0000000000200000\n"}
	got := AmbientCapabilitiesCheck{}.Evaluate(ctxWith(fs, discovery.Environment{}))
	if len(got) != 1 || got[0].ID != "EW-PRIV-010" || got[0].Severity != findings.SevMedium {
		t.Fatalf("expected EW-PRIV-010 medium (dangerous), got %+v", got)
	}
	if got[0].EffectiveState() != findings.StateControlWeakness {
		t.Fatalf("expected control-weakness, got %s", got[0].EffectiveState())
	}
}

func TestAmbientCapabilitiesNonDangerous(t *testing.T) {
	// cap_net_bind_service is bit 10 -> 0x400, not in the dangerous set.
	fs := map[string]string{"/proc/self/status": "CapAmb:\t0000000000000400\n"}
	got := AmbientCapabilitiesCheck{}.Evaluate(ctxWith(fs, discovery.Environment{}))
	if len(got) != 1 || got[0].ID != "EW-PRIV-010" || got[0].Severity != findings.SevLow {
		t.Fatalf("expected EW-PRIV-010 low (non-dangerous), got %+v", got)
	}
}

func TestAmbientCapabilitiesZeroIsNoFinding(t *testing.T) {
	fs := map[string]string{"/proc/self/status": "CapAmb:\t0000000000000000\n"}
	if got := (AmbientCapabilitiesCheck{}).Evaluate(ctxWith(fs, discovery.Environment{})); len(got) != 0 {
		t.Fatalf("zero ambient set should yield no finding, got %+v", got)
	}
}

func TestAmbientCapabilitiesMissingFieldIsNoFinding(t *testing.T) {
	fs := map[string]string{"/proc/self/status": "CapEff:\t0000000000200000\n"}
	if got := (AmbientCapabilitiesCheck{}).Evaluate(ctxWith(fs, discovery.Environment{})); len(got) != 0 {
		t.Fatalf("absent CapAmb should yield no finding, got %+v", got)
	}
}
