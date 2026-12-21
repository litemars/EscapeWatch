package checks

import (
	"testing"

	"github.com/litemars/escapewatch/internal/discovery"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

func TestUnixSocketDiscoveryKnownAndOther(t *testing.T) {
	src := evidence.MapSource{
		Entries:  map[string][]string{"/run": {"docker.sock", "myapp.sock"}},
		Sockets:  map[string]bool{"/run/docker.sock": true, "/run/myapp.sock": true},
		Writable: map[string]bool{"/run/docker.sock": true, "/run/myapp.sock": true},
	}
	got := UnixSocketDiscoveryCheck{}.Evaluate(Context{Src: src})
	known := findByID(got, "EW-SOCK-001")
	if known == nil || known.Severity != findings.SevCritical {
		t.Fatalf("expected EW-SOCK-001 critical for docker.sock, got %+v", got)
	}
	other := findByID(got, "EW-SOCK-002")
	if other == nil || other.EffectiveState() != findings.StateControlPresent {
		t.Fatalf("expected EW-SOCK-002 info/control-present for other socket, got %+v", got)
	}
}

func TestUnixSocketDiscoveryNonWritableIgnored(t *testing.T) {
	src := evidence.MapSource{
		Entries: map[string][]string{"/run": {"docker.sock"}},
		Sockets: map[string]bool{"/run/docker.sock": true},
		// not writable
	}
	got := UnixSocketDiscoveryCheck{}.Evaluate(Context{Src: src})
	if len(got) != 0 {
		t.Fatalf("non-writable socket must not be reported, got %+v", got)
	}
}

func TestAbstractSocketDangerous(t *testing.T) {
	unix := "Num RefCount Protocol Flags Type St Inode Path\n" +
		"0000000000000000: 00000002 00000000 00010000 0001 01 12345 @/containerd-shim/abc.sock\n" +
		"0000000000000000: 00000002 00000000 00010000 0001 01 23456 /run/app.sock\n"
	src := evidence.MapSource{Files: map[string]string{"/proc/net/unix": unix}}
	got := AbstractSocketCheck{}.Evaluate(Context{Src: src})
	f := findByID(got, "EW-SOCK-004")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("expected EW-SOCK-004 high for abstract containerd-shim socket, got %+v", got)
	}
	if len(got) != 1 {
		t.Fatalf("only the abstract dangerous socket should be flagged, got %+v", got)
	}
}

func TestDirtyPipeVulnerableAndPatched(t *testing.T) {
	vuln := DirtyPipeCheck{}.Evaluate(ctxWith(nil, discovery.Environment{KernelVersion: "5.16.5"}))
	f := findByID(vuln, "EW-KERN-001")
	if f == nil || f.Severity != findings.SevHigh || f.EffectiveState() != findings.StatePotentialExposure {
		t.Fatalf("5.16.5 should be high potential-exposure, got %+v", vuln)
	}
	patched := DirtyPipeCheck{}.Evaluate(ctxWith(nil, discovery.Environment{KernelVersion: "5.17.0"}))
	if len(patched) != 0 {
		t.Fatalf("5.17.0 should not be vulnerable, got %+v", patched)
	}
}

func TestDirtyPipeUnparseable(t *testing.T) {
	got := DirtyPipeCheck{}.Evaluate(ctxWith(nil, discovery.Environment{KernelVersion: "not-a-version"}))
	f := findByID(got, "EW-KERN-001")
	if f == nil || f.Severity != findings.SevMedium {
		t.Fatalf("unparseable version should yield medium inconclusive finding, got %+v", got)
	}
}

func TestUnprivilegedBPFPosture(t *testing.T) {
	on := UnprivilegedBPFCheck{}.Evaluate(ctxWith(
		map[string]string{"/proc/sys/kernel/unprivileged_bpf_disabled": "0\n"}, discovery.Environment{}))
	if f := findByID(on, "EW-KERN-003"); f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("bpf=0 should be high, got %+v", on)
	}
	restricted := UnprivilegedBPFCheck{}.Evaluate(ctxWith(
		map[string]string{"/proc/sys/kernel/unprivileged_bpf_disabled": "1\n"}, discovery.Environment{}))
	f := findByID(restricted, "EW-KERN-003")
	if f == nil || f.EffectiveState() != findings.StateControlPresent {
		t.Fatalf("bpf=1 should be control-present, got %+v", restricted)
	}
}

func TestIoUringUAFRange(t *testing.T) {
	vuln := IoUringUAFCheck{}.Evaluate(ctxWith(nil, discovery.Environment{KernelVersion: "6.6.10"}))
	if f := findByID(vuln, "EW-KERN-004"); f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("6.6.10 should be vulnerable high, got %+v", vuln)
	}
	patched := IoUringUAFCheck{}.Evaluate(ctxWith(nil, discovery.Environment{KernelVersion: "6.6.20"}))
	if len(patched) != 0 {
		t.Fatalf("6.6.20 should not be vulnerable, got %+v", patched)
	}
}

func TestOverlayFSRequiresAllConditions(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{
		"/proc/self/mountinfo":               "60 1 0:50 / / rw,relatime - overlay overlay rw\n",
		"/proc/sys/user/max_user_namespaces": "15000\n",
	}}
	got := OverlayFSCheck{}.Evaluate(Context{Env: discovery.Environment{KernelVersion: "6.1.0"}, Src: src})
	if f := findByID(got, "EW-KERN-002"); f == nil || f.Severity != findings.SevMedium {
		t.Fatalf("6.1.0 + overlay + userns should be medium, got %+v", got)
	}
	// Without overlay mounted, no finding.
	noOverlay := evidence.MapSource{Files: map[string]string{"/proc/sys/user/max_user_namespaces": "15000\n"}}
	if out := (OverlayFSCheck{}).Evaluate(Context{Env: discovery.Environment{KernelVersion: "6.1.0"}, Src: noOverlay}); len(out) != 0 {
		t.Fatalf("no overlay mount should produce no finding, got %+v", out)
	}
}
