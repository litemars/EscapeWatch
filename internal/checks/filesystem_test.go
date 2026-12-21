package checks

import (
	"testing"

	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

func TestSensitiveMountsHostRoot(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{
		"/proc/mounts": "/dev/sda1 /hostfs ext4 rw,relatime 0 0\n",
	}}
	got := SensitiveMountsCheck{}.Evaluate(Context{Src: src})
	f := findByID(got, "EW-FS-002")
	if f == nil || f.Severity != findings.SevCritical {
		t.Fatalf("expected EW-FS-002 critical, got %+v", got)
	}
}

func TestSensitiveMountsHostEtcWritable(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{
		"/proc/mounts":      "/dev/sda1 /host-etc ext4 rw,relatime 0 0\n/etc/hosts /etc/hosts none rw,bind 0 0\n",
		"/proc/1/mountinfo": "36 35 0:30 /etc /host-etc rw,relatime - ext4 /dev/sda1 rw\n",
	}}
	got := SensitiveMountsCheck{}.Evaluate(Context{Src: src})
	f := findByID(got, "EW-FS-003")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("expected EW-FS-003 high (writable host /etc), got %+v", got)
	}
	// Single-file plumbing must never be flagged.
	if len(got) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", got)
	}
}

func TestReadOnlyRootfsWritable(t *testing.T) {
	rw := evidence.MapSource{Files: map[string]string{"/proc/mounts": "/dev/sda1 / ext4 rw,relatime 0 0\n"}}
	if findByID(ReadOnlyRootfsCheck{}.Evaluate(Context{Src: rw}), "EW-FS-006") == nil {
		t.Fatal("expected EW-FS-006 for writable rootfs")
	}
	ro := evidence.MapSource{Files: map[string]string{"/proc/mounts": "/dev/sda1 / ext4 ro,relatime 0 0\n"}}
	if got := (ReadOnlyRootfsCheck{}).Evaluate(Context{Src: ro}); len(got) != 0 {
		t.Fatalf("read-only rootfs must produce no finding, got %+v", got)
	}
}

func TestWritableCgroupV1VsV2(t *testing.T) {
	v1 := evidence.MapSource{
		Dirs:     map[string]bool{"/sys/fs/cgroup": true},
		Writable: map[string]bool{"/sys/fs/cgroup": true},
	}
	f := findByID(WritableCgroupCheck{}.Evaluate(Context{Src: v1}), "EW-FS-004")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("cgroup v1 writable should be high, got %+v", f)
	}
	v2 := evidence.MapSource{
		Dirs:     map[string]bool{"/sys/fs/cgroup": true, "/sys/fs/cgroup/cgroup.controllers": true},
		Writable: map[string]bool{"/sys/fs/cgroup": true},
	}
	f = findByID(WritableCgroupCheck{}.Evaluate(Context{Src: v2}), "EW-FS-004")
	if f == nil || f.Severity != findings.SevMedium {
		t.Fatalf("cgroup v2 writable should be medium, got %+v", f)
	}
}

func TestProcSysWritableAndUnsafeValue(t *testing.T) {
	src := evidence.MapSource{
		Dirs:     map[string]bool{"/proc/sys/kernel/core_pattern": true},
		Writable: map[string]bool{"/proc/sys/kernel/core_pattern": true},
		Files:    map[string]string{"/proc/sys/kernel/kptr_restrict": "0\n"},
	}
	got := ProcSysWriteCheck{}.Evaluate(Context{Src: src})
	if findByID(got, "EW-FS-005") == nil {
		t.Fatalf("expected EW-FS-005 for writable core_pattern, got %+v", got)
	}
	fv := findByID(got, "EW-FS-012")
	if fv == nil || fv.Severity != findings.SevMedium {
		t.Fatalf("expected EW-FS-012 medium for kptr_restrict=0, got %+v", got)
	}
}

func TestDeviceMountWholeFs(t *testing.T) {
	src := evidence.MapSource{Files: map[string]string{
		"/proc/1/mountinfo": "36 35 8:1 / /mnt/disk rw,relatime - ext4 /dev/sdb1 rw\n",
	}}
	f := findByID(DeviceMountsCheck{}.Evaluate(Context{Src: src}), "EW-FS-007")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("expected EW-FS-007 high, got %+v", f)
	}
	// A single-file bind (non-"/" source root) must not be flagged.
	single := evidence.MapSource{Files: map[string]string{
		"/proc/1/mountinfo": "36 35 8:1 /etc/hosts /etc/hosts rw,relatime - ext4 /dev/sdb1 rw\n",
	}}
	if got := (DeviceMountsCheck{}).Evaluate(Context{Src: single}); len(got) != 0 {
		t.Fatalf("single-file bind must not be flagged as device mount, got %+v", got)
	}
}

func TestCgroupReleaseAgentV2ControlPresent(t *testing.T) {
	src := evidence.MapSource{Dirs: map[string]bool{"/sys/fs/cgroup/cgroup.controllers": true}}
	f := findByID(CgroupReleaseAgentCheck{}.Evaluate(Context{Src: src}), "EW-FS-008")
	if f == nil || f.EffectiveState() != findings.StateControlPresent {
		t.Fatalf("cgroup v2 should be control-present INFO, got %+v", f)
	}
}

func TestCgroupReleaseAgentV1Writable(t *testing.T) {
	src := evidence.MapSource{
		Entries:  map[string][]string{"/sys/fs/cgroup": {"memory"}},
		Dirs:     map[string]bool{"/sys/fs/cgroup/memory/release_agent": true},
		Writable: map[string]bool{"/sys/fs/cgroup/memory/release_agent": true},
	}
	f := findByID(CgroupReleaseAgentCheck{}.Evaluate(Context{Src: src}), "EW-FS-008")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("writable v1 release_agent should be high, got %+v", f)
	}
}

func TestCgroupReleaseAgentV1PresentReadOnly(t *testing.T) {
	src := evidence.MapSource{
		Entries: map[string][]string{"/sys/fs/cgroup": {"memory"}},
		Dirs:    map[string]bool{"/sys/fs/cgroup/memory/release_agent": true},
	}
	f := findByID(CgroupReleaseAgentCheck{}.Evaluate(Context{Src: src}), "EW-FS-008")
	if f == nil || f.Severity != findings.SevLow {
		t.Fatalf("read-only v1 release_agent should be low, got %+v", f)
	}
}

func TestWritableHostBindMountHostRoot(t *testing.T) {
	src := evidence.MapSource{
		Files: map[string]string{
			"/proc/1/mountinfo":  "60 35 8:1 /data /opt/data rw,relatime - ext4 /dev/sda1 rw\n",
			"/proc/self/status":  "Uid:\t0\t0\t0\t0\n",
			"/proc/self/uid_map": "         0          0 4294967295\n",
		},
		Writable: map[string]bool{"/opt/data": true},
	}
	f := findByID(WritableHostBindMountCheck{}.Evaluate(Context{Src: src}), "EW-FS-010")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("expected EW-FS-010 high (root + host userns), got %+v", f)
	}
}

func TestWritableHostBindMountNosuidSkipped(t *testing.T) {
	src := evidence.MapSource{
		Files:    map[string]string{"/proc/1/mountinfo": "60 35 8:1 /data /opt/data rw,nosuid - ext4 /dev/sda1 rw\n"},
		Writable: map[string]bool{"/opt/data": true},
	}
	if got := (WritableHostBindMountCheck{}).Evaluate(Context{Src: src}); len(got) != 0 {
		t.Fatalf("nosuid bind mount must not be flagged, got %+v", got)
	}
}

func TestReadOnlyMountGateBlocksWritability(t *testing.T) {
	// Even if access(2) says writable, a read-only backing mount wins.
	src := evidence.MapSource{
		Files:    map[string]string{"/proc/mounts": "cgroup /sys/fs/cgroup tmpfs ro,relatime 0 0\n"},
		Dirs:     map[string]bool{"/sys/fs/cgroup": true},
		Writable: map[string]bool{"/sys/fs/cgroup": true},
	}
	if got := (WritableCgroupCheck{}).Evaluate(Context{Src: src}); len(got) != 0 {
		t.Fatalf("read-only cgroup mount must not be reported writable, got %+v", got)
	}
}
