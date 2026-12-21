package checks

import (
	"testing"

	"github.com/litemars/escapewatch/internal/discovery"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

func findByID(fs []findings.Finding, id string) *findings.Finding {
	for i := range fs {
		if fs[i].ID == id {
			return &fs[i]
		}
	}
	return nil
}

func TestCapabilitiesAllCaps(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{
		"/proc/self/status":             "CapEff:\t000001ffffffffff\n",
		"/proc/self/uid_map":            "         0          0 4294967295\n",
		"/proc/sys/kernel/cap_last_cap": "40",
	}}
	got := CapabilitiesCheck{}.Evaluate(Context{Env: discovery.Environment{}, Src: src})
	f := findByID(got, "EW-PRIV-001")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("expected EW-PRIV-001 high (initial userns), got %+v", got)
	}
	// All-caps includes cap_dac_read_search and cap_bpf, which get dedicated findings.
	if findByID(got, "EW-PRIV-011") == nil || findByID(got, "EW-PRIV-012") == nil {
		t.Fatalf("expected EW-PRIV-011 and EW-PRIV-012 alongside all-caps, got %+v", got)
	}
}

func TestCapabilitiesCriticalSubset(t *testing.T) {
	// cap_sys_admin is bit 21 -> 0x200000.
	src := evidence.MapSource{Files: map[string]string{
		"/proc/self/status":  "CapEff:\t0000000000200000\n",
		"/proc/self/uid_map": "         0          0 4294967295\n",
	}}
	got := CapabilitiesCheck{}.Evaluate(Context{Src: src})
	if findByID(got, "EW-PRIV-002") == nil {
		t.Fatalf("expected EW-PRIV-002 for cap_sys_admin, got %+v", got)
	}
	if findByID(got, "EW-PRIV-001") != nil {
		t.Fatalf("single critical cap must not be reported as all-caps")
	}
}

func TestRootUser(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{
		"/proc/self/status": "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
	}}
	got := RootUserCheck{}.Evaluate(Context{Src: src})
	f := findByID(got, "EW-PRIV-008")
	if f == nil || f.Severity != findings.SevMedium {
		t.Fatalf("expected EW-PRIV-008 medium, got %+v", got)
	}
}

func TestNoNewPrivs(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{"/proc/self/status": "NoNewPrivs:\t0\n"}}
	if findByID(NoNewPrivsCheck{}.Evaluate(Context{Src: src}), "EW-PRIV-009") == nil {
		t.Fatal("expected EW-PRIV-009 when NoNewPrivs is 0")
	}
}

func TestAppArmorUnconfined(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{"/proc/self/attr/current": "unconfined\n"}}
	if findByID(AppArmorCheck{}.Evaluate(Context{Src: src}), "EW-PRIV-006") == nil {
		t.Fatal("expected EW-PRIV-006 for unconfined AppArmor")
	}
	ok := evidence.MapSource{Files: map[string]string{"/proc/self/attr/current": "docker-default (enforce)\n"}}
	if len(AppArmorCheck{}.Evaluate(Context{Src: ok})) != 0 {
		t.Fatal("a named AppArmor profile should not be flagged")
	}
}

func TestUserNamespaceAbsence(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{
		"/proc/self/uid_map": "         0          0 4294967295\n",
	}}
	f := findByID(UserNamespaceAbsenceCheck{}.Evaluate(Context{Src: src}), "EW-NS-005")
	if f == nil || f.Severity != findings.SevMedium {
		t.Fatalf("expected EW-NS-005 medium, got nothing")
	}
	// Remapped root (outside != 0) is not flagged.
	remapped := evidence.MapSource{Files: map[string]string{
		"/proc/self/uid_map": "         0     100000      65536\n",
	}}
	if len(UserNamespaceAbsenceCheck{}.Evaluate(Context{Src: remapped})) != 0 {
		t.Fatal("remapped user namespace must not be flagged")
	}
}

func TestHostPIDKernelThreadVisible(t *testing.T) {
	src := evidence.MapSource{
		Entries: map[string][]string{"/proc": {"1", "2", "100"}},
		Files: map[string]string{
			"/proc/1/cmdline": "/sbin/init",
			"/proc/2/cmdline": "",
			"/proc/2/comm":    "kthreadd\n",
		},
		Links: map[string]string{"/proc/1/ns/pid": "pid:[4026531836]"},
	}
	f := findByID(HostPIDCheck{}.Evaluate(Context{Src: src}), "EW-NS-001")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("expected EW-NS-001 high when kernel threads are visible, got nothing")
	}
}

func TestHostNetworkInodeMatch(t *testing.T) {
	src := evidence.MapSource{
		Links: map[string]string{
			"/proc/self/ns/net": "net:[4026531992]",
			"/proc/1/ns/net":    "net:[4026531992]",
		},
		Files: map[string]string{
			"/proc/2/cmdline": "",
			"/proc/2/comm":    "kworker/0:0\n",
		},
	}
	f := findByID(HostNetworkCheck{}.Evaluate(Context{Src: src}), "EW-NS-002")
	if f == nil || f.Confidence != findings.ConfHigh {
		t.Fatalf("expected EW-NS-002 high-confidence on net-ns inode match, got %+v", f)
	}
}
