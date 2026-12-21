package checks

import (
	"strings"
	"testing"

	"github.com/litemars/escapewatch/internal/discovery"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

const allCapsHex = "000001ffffffffff"

func TestIsSensitiveKey(t *testing.T) {
	cases := map[string]bool{
		"AWS_SECRET_ACCESS_KEY": true,  // aws_secret substring
		"DB_PASSWORD":           true,  // password token
		"APIKEY":                true,  // apikey token
		"MY_API_KEY":            true,  // api_key substring
		"JWT":                   true,  // jwt token
		"PATH":                  false, // benign
		"MYAPIKEYS":             false, // apikey not a whole token
	}
	for k, want := range cases {
		if got := isSensitiveKey(k); got != want {
			t.Errorf("isSensitiveKey(%q) = %v, want %v", k, got, want)
		}
	}
}

func TestEnvironmentSecretsRedactsValues(t *testing.T) {
	environ := "AWS_SECRET_ACCESS_KEY=supersecret\x00PATH=/usr/bin\x00DB_PASSWORD=hunter2\x00"
	src := evidence.MapSource{Files: map[string]string{"/proc/self/environ": environ}}
	got := EnvironmentSecretsCheck{}.Evaluate(Context{Src: src})
	f := findByID(got, "EW-SECRET-001")
	if f == nil {
		t.Fatalf("expected EW-SECRET-001, got %+v", got)
	}
	if strings.Contains(f.Evidence, "supersecret") || strings.Contains(f.Evidence, "hunter2") {
		t.Fatalf("evidence must not contain secret values: %q", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "AWS_SECRET_ACCESS_KEY") {
		t.Fatalf("evidence should name the sensitive keys: %q", f.Evidence)
	}
}

func TestMountedSecretsFileAndDir(t *testing.T) {
	file := evidence.MapSource{Files: map[string]string{"/root/.aws/credentials": "[default]\nkey=x\n"}}
	if findByID(MountedSecretsCheck{}.Evaluate(Context{Src: file}), "EW-SECRET-002") == nil {
		t.Fatal("expected EW-SECRET-002 for readable credentials file")
	}
	dir := evidence.MapSource{
		Entries:  map[string][]string{"/root/.ssh": {"id_rsa"}},
		Readable: map[string]bool{"/root/.ssh/id_rsa": true},
	}
	if findByID(MountedSecretsCheck{}.Evaluate(Context{Src: dir}), "EW-SECRET-002") == nil {
		t.Fatal("expected EW-SECRET-002 for readable secret in directory")
	}
}

func TestProcessEnvironSecrets(t *testing.T) {
	src := evidence.MapSource{
		Entries: map[string][]string{"/proc": {"1", "42"}},
		Files: map[string]string{
			"/proc/42/environ": "API_KEY=abc\x00FOO=bar\x00",
		},
	}
	got := ProcessEnvironCheck{}.Evaluate(Context{Src: src})
	f := findByID(got, "EW-SECRET-003")
	if f == nil || f.EffectiveState() != findings.StatePotentialExposure {
		t.Fatalf("expected EW-SECRET-003 (low confidence -> potential-exposure), got %+v", got)
	}
	if !strings.Contains(f.Evidence, "42") {
		t.Fatalf("evidence should list the exposing PID, got %q", f.Evidence)
	}
}

func TestPtraceHostPIDChain(t *testing.T) {
	src := evidence.MapSource{
		Entries: map[string][]string{"/proc": {"1", "2"}},
		Files: map[string]string{
			"/proc/self/status":  "CapEff:\t" + allCapsHex + "\n",
			"/proc/self/uid_map": "         0          0 4294967295\n",
			"/proc/2/cmdline":    "",
			"/proc/2/comm":       "kthreadd\n",
		},
	}
	ctx := Context{Env: discovery.Environment{IsContainer: true}, Src: src}
	f := findByID(PtraceHostPIDChainCheck{}.Evaluate(ctx), "EW-CHAIN-001")
	if f == nil || f.Severity != findings.SevCritical {
		t.Fatalf("expected EW-CHAIN-001 critical, got %+v", f)
	}
}

func TestPtraceHostPIDChainNeedsHostPID(t *testing.T) {
	// cap present, user-ns initial, but no kernel thread visible -> no chain.
	src := evidence.MapSource{
		Entries: map[string][]string{"/proc": {"1"}},
		Files: map[string]string{
			"/proc/self/status":  "CapEff:\t" + allCapsHex + "\n",
			"/proc/self/uid_map": "         0          0 4294967295\n",
		},
	}
	ctx := Context{Env: discovery.Environment{IsContainer: true}, Src: src}
	if got := (PtraceHostPIDChainCheck{}).Evaluate(ctx); len(got) != 0 {
		t.Fatalf("no host-PID visibility should mean no chain, got %+v", got)
	}
}

func TestSysAdminCgroupV1Chain(t *testing.T) {
	src := evidence.MapSource{
		Entries:  map[string][]string{"/sys/fs/cgroup": {"memory"}},
		Dirs:     map[string]bool{"/sys/fs/cgroup/memory/release_agent": true},
		Writable: map[string]bool{"/sys/fs/cgroup/memory/release_agent": true},
		Files: map[string]string{
			"/proc/self/status":  "CapEff:\t" + allCapsHex + "\n",
			"/proc/self/uid_map": "         0          0 4294967295\n",
			"/proc/mounts":       "cgroup /sys/fs/cgroup/memory cgroup rw,memory 0 0\n",
		},
	}
	ctx := Context{Env: discovery.Environment{IsContainer: true}, Src: src}
	f := findByID(SysAdminCgroupV1ChainCheck{}.Evaluate(ctx), "EW-CHAIN-002")
	if f == nil || f.Severity != findings.SevCritical {
		t.Fatalf("expected EW-CHAIN-002 critical, got %+v", f)
	}
}

func TestSysAdminCgroupV1ChainSkippedOnV2(t *testing.T) {
	src := evidence.MapSource{
		Dirs: map[string]bool{"/sys/fs/cgroup/cgroup.controllers": true},
		Files: map[string]string{
			"/proc/self/status":  "CapEff:\t" + allCapsHex + "\n",
			"/proc/self/uid_map": "         0          0 4294967295\n",
		},
	}
	ctx := Context{Env: discovery.Environment{IsContainer: true}, Src: src}
	if got := (SysAdminCgroupV1ChainCheck{}).Evaluate(ctx); len(got) != 0 {
		t.Fatalf("cgroup v2 should suppress the release_agent chain, got %+v", got)
	}
}

func TestHostNetRootAbstractSocketChain(t *testing.T) {
	unix := "Num ...\n0000: 00000002 0 0 0001 01 123 @/containerd-shim/x.sock\n"
	src := evidence.MapSource{Files: map[string]string{
		"/proc/self/status":  "Uid:\t0\t0\t0\t0\n",
		"/proc/self/uid_map": "         0          0 4294967295\n",
		"/proc/net/unix":     unix,
	}}
	ctx := Context{Env: discovery.Environment{IsContainer: true}, Src: src}
	f := findByID(HostNetworkRootAbstractSocketChainCheck{}.Evaluate(ctx), "EW-CHAIN-003")
	if f == nil || f.Severity != findings.SevCritical {
		t.Fatalf("expected EW-CHAIN-003 critical, got %+v", f)
	}
}
